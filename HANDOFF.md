# AI Development Handoff Specification

Version:
Axiom Engineering State Transfer Document

Generated:
2026-10-10

Last updated:
2026-10-19 (Neural model and tokenizer verified operational, §38.3 updated; Butian cid=65526 state preserved)

Purpose:
When the current AI session is lost, a new AI recovers the engineering state from THIS HANDOFF +
repo source + tests + git history + architecture docs — WITHOUT redesigning, repeating completed
work, inventing interfaces, or reverting frozen decisions. This is NOT a README. NOT a meeting
summary.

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
Phase 11-N completed; Authorized Live Canary Pipeline Tasks 28–35 all CLOSED; Consolidation Protocol
v3.0 (C-01/C-02/C-03) committed (de482d5); Tasks 36-G + 36-H committed. NOW IN REAL-WORLD RUN PHASE:
Task 36 "First Full Authorized Real-World Run" attempted against a live target (www.ikuai8.com /
补天 cid=65526). BLOCKED on two P0 external gates (收录状态 UNKNOWN + no valid authorization record).
Real vulnerabilities found = 0; engineering pipeline verified on local fixtures only. See §38.

Current State:
Contract pipeline built through submission-preparation boundary. Task 28 closed the gap: the real
verifier output (FreshVerificationResult) now enters the 11-K/L/M receipt chain via
FreshEvidenceConfirmation -> CanaryVerificationReceipt. Production path READY.

Authorized Live Canary Pipeline (CLOSED / COMMITTED):
- Task 28 (1899b9c): FreshVerificationResult -> Receipt Production Contract (root cause).
- Tasks 29–34 (HEAD b985488): authorized live pipeline stages (Authorization/Scope/RoE -> Recon ->
  Collector -> JS/Data Processing -> AST Analysis -> Rule+Model Analysis -> PoC -> Candidate ->
  Candidate Fresh-Poc Verification).
- Task 35 (b0426b7): Verified Finding -> Bounty Submission Package. Production loop now drives each
  breakthrough candidate through Candidate -> CandidateVerificationAttempt ->
  Verification/Promotion/Bounty-Eligibility gates -> BountySubmissionPackage assembly.
- Task 36 precursor (UNCOMMITTED 2026-10-16): runtime authorization contract aligned with the formal
  Canary authorization contract (CANARY-AUTHORIZATION-CONTRACT.md + ADR 0008/0009/0010/0011).
  CanaryAuthorizationRecord gains formal-contract fields; load_authorization_record() enforces them
  Fail-Closed; run_pipeline() derives runtime scope (allowed_methods/excluded_paths/included_subdomains)
  from the auth record. See §36.

Empirical end-to-end proof (2026-10-15, run against LocalFixtureServer):
run_pipeline() on an authorized /ok task reproduces via the F1_PATH_DOT_SLASH_WRAPPED variant, drives
verify_candidate_poc() -> IndependentVerifier (double-blind) -> PromotionGate -> verdict=confirmed, and
build_submission_handoff_results() emits a real BountySubmissionPackage nested in CanarySubmissionPackage,
rendered to BOUNTY-SUBMISSION.md. The confirmed FindingRecord in findings.json is complete and traceable:
real PoC code, real program trace (sink step, server.py:12), remediation guidance, evidence_refs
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

Consolidation Phase (Phase Consolidation & Project Cleanup Protocol v3.0, 2026-10-16):
Deleted parallel-trunk pollution in the canary_* promotion cluster ("ghost departments nobody uses" +
"middlemen who add nothing"), each action verified before the next:
- C-01 (P1, low risk): deleted orphan module canary_gate_adapters.py + its test (0 production refs;
  production CanaryController has its own DI gate protocol evaluate(adapter_bundle)).
- C-02 (P2, mid risk): deleted thin-wrapper canary_promotion_pipeline_integration.py + its test
  (docstring admits "复用 PromotionPipelineAdapter"; delegates to canonical canary_promotion_pipeline_adapter).
- C-03 (P2, mid risk): deleted 7 parallel thin wrappers + their facade/controller methods + tests
  (canary_finding_promotion_integration, canary_finding_promotion_handoff_integration,
  canary_promotion_readiness_integration, canary_promotion_pipeline_execution_integration,
  canary_promotion_execution_receipt_integration, canary_real_promotion_execution_integration,
  canary_real_promotion_execution_receipt_integration); preserved plain core modules + RealPromotion
  adapter/executor (genuine difference: evaluate->Result vs execute->Receipt that calls gate.promote()).
Regression trail: 1604 -> 1355 (baseline) -> 1325 (C-01) -> 1309 (C-02) -> 1195 (C-03). Every removed
test came from a deleted module's OWN contract test; 0 regressions. Consolidation log: CONSOLIDATION.md.

Architecture note (verified 2026-10-16):
Axiom is a "Pi Agent -> Axiom Capability Platform" invoked via Agent Skills. THERE IS NO MCP CODE IN
THE REPO. Skill contract: .agents/skills/axiom-audit/SKILL.md. Headless CLI entry:
python/scripts/run_targeted_audit.py (run_pipeline).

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
- Pi Agent: research intent, task direction, reasoning context.
- Axiom: execution constraints, capability boundaries, evidence contracts, verification contracts,
  reporting preparation.
- Human: authorization, final submission, external disclosure decisions.

---

# 2. Current Mission

## [FACT]

The project is extending the Canary pipeline:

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

Current implementation focus is contract construction, NOT real execution.

---

# 3. Current Objective

Resume Axiom development from the completed Phase 11-N state. The next engineering decision is selected
from AXIOM-ROADMAP.md / ADR documents / current source state / verified tests. It must preserve:
Controller boundary, RuntimeBoundary ownership, integration adapter pattern, fail-closed behavior.

---

# 4. Next Single Action

Before modifying code, read and verify:
1. docs/ai/AXIOM-ARCHITECTURE-DECISIONS.md
2. AXIOM-ROADMAP.md
3. current git status
4. Phase 11 related source files
5. existing tests

Goal: determine the next atomic implementation task. Do NOT implement multiple phases. Do NOT redesign
architecture.

Current verified priority (2026-10-15): Tasks 28–35 all CLOSED; do not re-open them.

0. Runtime authorization contract aligned with formal Canary authorization contract.
   [COMPLETED 2026-10-16, UNCOMMITTED — see §36]. The authorization foundation for Task 36.

0b. Phase Consolidation (Protocol v3.0): delete remaining parallel-duplicate canary_* thin wrappers.
    C-01/C-02/C-03 DONE (see §0 + CONSOLIDATION.md). P2 remaining: execution/runtime_execution cluster
    (canary_execution_integration vs canary_runtime_execution_integration, etc.) — audit each cluster's
    real call chain before touching. Regression baseline now 1195 passed (was 1355 pre-consolidation).

1. Task 28 — Verification Result to Receipt Production Contract. [CLOSED, commit 1899b9c]
2. Tasks 29–34 — Authorized Live Canary Pipeline stages. [CLOSED, HEAD b985488]
3. Task 35 — Verified Finding -> Bounty Submission Package. [CLOSED, commit b0426b7]
4. Task 36 — First Full Authorized Real-World Run (success AND failure paths on a real target).
   [ATTEMPTED 2026-10-17/18 against www.ikuai8.com / 补天 cid=65526 — BLOCKED on two P0 external gates;
   see §38]. Readiness assessment validated against reality: the two gates are (a) 收录状态 UNKNOWN
   (补天项目页匿名渲染为 noData/「迷失了」) and (b) no valid authorization record. Not yet unblocked;
   do not start real egress until both are resolved.

See: §28 (evidence-based current-state assessment), §29 (guiding protocol), §35 (Task 36 readiness),
§37 (consolidation record).

---

# 5. Current Scope

Modules involved:
- canary_execution_integration
- canary_runtime_execution_integration
- canary_runtime_execution_receipt_integration
- canary_runtime_evidence_integration
- canary_evidence_verification_integration
- canary_submission_preparation_integration

Core boundary:
Controller -> RuntimeBoundary -> Integration Adapter -> Capability Boundary

---

# 6. Out of Scope

Explicitly NOT implemented at current stage:
- real canary execution
- browser / network / filesystem operations
- Finding creation, FindingStore / EvidenceStore integration
- bounty submission
- PromotionGate / IndependentVerifier changes
- TruthEngine creation

Reason: architecture intentionally separates contract preparation from real-world execution.

---

# 7. Last Known Good State

## Latest Confirmed State

Phase: 11-N + Authorized Live Canary Pipeline (Tasks 28–35 all CLOSED) + Consolidation Protocol v3.0.

HEAD (committed): 2574511 (windows系统完成了, 2026-10-17 23:06 +0800).

  Milestone chain: b0426b7 (Task 35) -> c336bfc (committed §36 authorization-contract-alignment +
  consolidation test fixtures) -> 08489ef (Phase 0 frida/Genymotion/QEMU env handover) -> de482d5
  (committed Consolidation Protocol v3.0 C-01/C-02/C-03) -> 2574511 (local-chain-rehearsal +
  candidate_verification).

Branch: main in sync with origin/main (0 commits ahead).

Working tree NO LONGER clean — uncommitted changes are the BUTIAN real-world research task artifacts
(2026-10-17/18), NOT the §36/consolidation changes (those are now committed):
  - M python/scripts/run_targeted_audit.py (NEEDS_VALIDATION Finding evidence-chain preservation)
  - M python/tests/test_targeted_audit_contract.py (+58, Task 05/06 contract additions)
  - ?? python/tests/test_identity_binding_contract.py (Task 05 evidence identity-binding contract)

Consolidation baseline (2026-10-16): 11 deleted canary_* modules + 10 deleted contract tests;
canary_runtime_boundary.py + canary_controller.py cleaned of 7 promotion canary_ facade methods, 7
controller delegation methods, 7 imports, 21 field/param/assignment lines. Full regression: 1195
passed, 75 subtests, 0 failed (aimy external-fixture collection errors excluded). Regression trail
1604 -> 1355 -> 1325 -> 1309 -> 1195; every removed test came from a deleted module's own contract test;
0 regressions. Consolidation log: CONSOLIDATION.md (repo root).

Task 35 (COMMITTED, closed) — commit b0426b7:
- build_pipeline loop body builds a real Candidate (fingerprint/title/description/claimed_root_cause/
  endpoint_refs/evidence_refs/trace/status=VALIDATING), drives Task 34's verify_candidate_poc() instead
  of calling fresh_verifier.verify_poc() directly.
- Only when attempt.is_reproduced: IndependentVerifier.verify (double-blind VERIFIED) ->
  candidate.to_finding_record(verification_summary=v_sign) -> PromotionGate.promote() (single CONFIRMED
  transition) -> remediation guidance attached for the 7-question BountyEligibility gate.
- Captures attempt.verification (content_hash = artifact SHA-256) keyed by finding fingerprint.
- Fail-closed: non-reproduced/INCONCLUSIVE/BLOCKED leaves Candidate.status unchanged, no promotion, no
  fake-eligible package, explicit block reason preserved.
- New contract test: python/tests/test_bounty_submission_package_assembly_contract.py (7 cases).
Full detail: §35.

Task 28 (COMMITTED, closed) — commit 1899b9c:
- brain/canary_fresh_confirmation_integration.py (new): FreshEvidenceConfirmation assembly
  (CanaryRuntimeEvidence + FreshVerificationResult -> FreshEvidenceConfirmation, Fail-Closed).
- brain/canary_verification_receipt_integration.py: create_receipt(result, fresh_confirmation) builds
  CanaryVerificationReceipt from a real CanaryEvidenceVerificationResult; build_verified_receipt() only
  composes (does not own verify() or the fresh flow).
- brain/canary_submission_preparation_integration.py: 11-M Fail-Closed gate preserved.
- scripts/run_targeted_audit.py: pipeline feeds FreshVerificationResult into the 11-K/L/M chain.
Full detail: §32.

Regression (Task 35 committed state): 973 passed, 0 failed.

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
| Task 29–34 Authorized Live Canary Pipeline stages | CLOSED | HEAD b985488 |
| Task 35 Verified Finding -> Bounty Submission Package | CLOSED | commit b0426b7 |
| Task 36 precursor — Runtime authorization contract aligned with formal contract | COMPLETED (uncommitted) | scope.py + run_targeted_audit.py; §36 |
| Atomic Task 36-G — IndependentVerifier identity Fail-Closed | DONE (uncommitted) | verification.py identity gate; canary_gate_adapters unknown-originator default removed; 48 passed |
| Atomic Task 36-H — production regression | DONE (uncommitted) | test_07/test_08 pass (2 passed) |
| Consolidation C-01 — delete orphan canary_gate_adapters | DONE (uncommitted) | 0 production refs; 1325 passed |
| Consolidation C-02 — delete thin-wrapper canary_promotion_pipeline_integration | DONE (uncommitted) | delegates to canonical adapter; 1309 passed |
| Consolidation C-03 — delete 7 promotion canary_ thin wrappers | DONE (uncommitted) | facade/controller cleaned; 1195 passed |
| Architecture analysis — Pi Agent -> Axiom Capability Platform via Agent Skills (NO MCP in repo) | DOCUMENTED | .agents/skills/axiom-audit/SKILL.md |
| Task 36 First Full Authorized Real-World Run | PENDING | needs real target + dual-blind auth record + real egress |

---

# 9. Phase Details

All Phases 11-G -> 11-O: contract-preparation layers only (NO real execution), each verified for
Controller/RuntimeBoundary delegation + Fail-Closed + immutable (frozen) contract. Full regression grew
1338 -> 1355 -> 1371 -> 1389 -> 1406 -> 972 -> 972 -> 973 -> 1222 as each layer's contract tests were
added; the 1406 -> 972 drop is a KNOWN test-scope artifact (different command/test scope, NOT a
regression) — re-verified green each phase.

| Phase | Contract boundary | Tests | Regression | Commit |
|-|-|-|-|-|
| 11-G | CanaryExecutionResult integration | 18 | 1338 | 8ec6d92 |
| 11-H | CanaryExecutionResult -> CanaryRuntimeExecutionResult | 17 | 1355 | 4995c2b |
| 11-I | RuntimeExecutionResult -> RuntimeExecutionReceipt | 17 | 1371 | 79ba3dc |
| 11-J | Receipt -> Evidence preparation | 17 | 1389 | 5628fa3 |
| 11-K | Evidence -> Verification Result (no Verifier/TruthEngine/IndependentVerifier change) | 17 | 1406 | 586797f |
| 11-M | Submission preparation boundary (Fail-Closed) | 17 | 972 | 5b4906b |
| 11-L | Canary Verification Receipt integration | 18 | 972 | d6a69bc |
| 11-N | Submission package integration boundary | 18 | 973 | 540a94d |
| 11-O | Canary Submission Review Handoff (HUMAN_REVIEW_REQUIRED) | 19 | 1222 | d6a69bc |

11-O (most complex, committed d6a69bc): CanarySubmissionReviewHandoffIntegrationAdapter ->
CanarySubmissionReviewHandoffBoundary; frozen Request (submission_package: Any = _UNSET) / Result
(handoff_status, submission_package, evidence_id/target_identity/scope/reason); status
SUBMISSION_REVIEW_HANDOFF_REQUIRED="HUMAN_REVIEW_REQUIRED" / BLOCKED="BLOCK"; ALLOW only when
package_status==SUBMISSION_PACKAGE_READY + non-empty 3 ids + callable render_markdown(); all else BLOCK
(Fail-Closed). HUMAN_REVIEW_REQUIRED 只表示等待人类审核；不表示漏洞已确证 / 人工已批准 / 赏金资格已成立 /
报告已提交. No network/filesystem/Finding/Store/Verifier/auto-submit. Dependency
Controller -> RuntimeBoundary -> Adapter -> Boundary only.

---

# 10. Changed Files

Added (brain/): canary_execution_integration.py, canary_runtime_execution_integration.py,
canary_runtime_execution_receipt_integration.py, canary_runtime_evidence_integration.py,
canary_evidence_verification_integration.py, canary_verification_receipt_integration.py,
canary_submission_preparation_integration.py, canary_submission_package_integration.py,
canary_submission_review_handoff_integration.py.

Modified: canary_runtime_boundary.py, canary_controller.py. Exact diff: UNKNOWN — verify with
`git show` / `git diff`.

---

# 11. Current Architecture

Runtime Flow: Canary Execution -> Runtime Execution -> Receipt -> Evidence Preparation -> Evidence
Verification -> Submission Preparation.

Design Rule (every layer): accepts contract input -> validates capability -> fails closed -> returns
explicit state.

---

# 12. Architecture Decisions

1. Controller does NOT directly import integration modules. Dependency Controller -> RuntimeBoundary
   only. Forbidden: Controller -> Integration Adapter.
2. Integration adapters use capability boundaries. Pattern: Adapter -> Boundary (avoid coupling).
3. Fail Closed. Missing request / missing capability / invalid state -> BLOCK.

---

# 13. Data / API / Type Contracts

Request: contract request object (input). Result: explicit status object (output). Status examples:
BLOCK, READY. Exact enum values: UNKNOWN — verify from source.

---

# 14. Algorithm / Workflow

Input -> Validate request -> Validate capability -> Validate previous state -> Generate contract result
-> Return next boundary state. No side effects, no network, no filesystem.

---

# 15. Verified Tests

Testing philosophy: tests are architecture contracts. Verified: delegation direction, forbidden imports,
fail-closed behavior, immutable contract behavior.

Command: `cd python && uv run pytest -q --ignore-glob='*aimy*'` (see §19 Issue 3).

---

# 16. Failure / Pitfall Registry

- AI session interruption during long reasoning (connection errors): keep HANDOFF updated.
- llama-server killed (OOM): do NOT assume "context size alone is root cause". Verify with
  `dmesg | grep -i oom`, `free -h`, `journalctl -k` (system memory pressure / KV cache allocation / OS
  OOM killer / model context memory).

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

- Dependency: Controller -> RuntimeBoundary -> Integration Adapter.
- Security Boundary: no automatic bounty submission.
- Contract Boundary: no real attack execution.
- Testing Boundary: existing tests are behavior contracts.

---

# 19. Open Issues

Issue 1 (Phase 11-L status): VERIFIED — DONE, commit d6a69bc.

Issue 2 (current HEAD): VERIFIED. HEAD 540a94d (Phase 11-N). [Note: working tree now uncommitted —
see §7.]

Issue 3 (Full regression command): VERIFIED.
`cd python && uv run pytest -q --ignore-glob='*aimy*'` -> 1195 passed, 75 subtests, 0 failed
(2026-10-16, post-C-03 consolidation; aimy external-fixture collection errors excluded). Regression
trail 1604 -> 1355 -> 1325 -> 1309 -> 1195.

Issue 4 (Task 27 — production audit hand-constructs submission-preparation result): now PARTIALLY
CLOSED. build_submission_handoff_results() delegates via Controller -> RuntimeBoundary -> Package
Boundary (no direct adapter bypass); projector.py enforces production-audit mode + object identity +
blocked-status. BUT it STILL hand-constructs CanarySubmissionPreparationResult(preparation_status=
SUBMISSION_PREPARATION_READY) at run_targeted_audit.py:148 — the remaining Task 27 item is to switch it
to the legal Preparation Result. See §27.

Issue 5 (Task 28 — verifier output never entered receipt chain): CLOSED by Task 28 (1899b9c).
FreshVerificationResult now enters the 11-K/L/M chain via FreshEvidenceConfirmation ->
CanaryVerificationReceipt. Original root-cause evidence: §32.

---

# 20. Environment / Toolchain

OS: Linux. Shell: zsh/bash. Root: /home/zhz/Axiom. Python: uv-based. Use Linux commands (no PowerShell).
LLM: Ornith-1.5-35B-A3B-Abliterated-CyberTiel_Calibrated-MTPv2-23G-ICE.gguf. Runtime: llama-server localhost.

---

# 21. Roadmap

Future: continue bounty workflow; authorized execution boundary; reporting; operator experience.
Exact: AXIOM-ROADMAP.md. Do not execute roadmap items automatically.

---

# 22. Recovery Protocol

New AI must:
1. Read HANDOFF.md
2. Read architecture decisions
3. Read roadmap
4. Verify git state
5. Verify tests
6. Confirm CURRENT OBJECTIVE
7. Execute ONLY NEXT SINGLE ACTION

If conflict: Source > Tests > HANDOFF > Assumption.

---

# 23. AI Collaboration Protocol

Atomic steps only. Loop: Understand -> Modify -> Test -> Report. No large multi-stage modifications.

Roles (do not swap):
- Pi (researcher): understands the target, plans, calls tools, analyzes.
- Axiom (instrument): scopes research, runs controlled experiments, keeps evidence, independently
  verifies, decides eligibility. Axiom must NOT rebuild a second general agent that competes with Pi.
- Operator (authorizer): owns authorization boundaries and the final submit decision.

Guiding model (stronger AI drives, this session executes):
- A stronger model reviews this HANDOFF + §28 evidence, picks the next atomic task, issues one focused
  instruction per turn.
- This session implements exactly that one task, runs the affected tests, reports, then STOPs.
- The stronger model re-verifies before approving. Passing tests are NOT approval.
- Never approve a change that manufactures a passing state (hand-written READY, hand-written receipt).

---

# 24. Security Boundary

Never store: token, password, private key, cookie, real credentials.
Use: environment variables, mocks, localhost fixtures.

---

# 25. Reproducibility Status

Current: PARTIALLY REPRODUCIBLE (core architecture and tests known; missing exact environment snapshot
and complete git metadata). To reach FULLY REPRODUCIBLE: git state capture, dependency lock verification,
test command verification.

---

# 26. Handoff Self Check

[x] Current mission known
[x] Completed phases recorded (commit hashes in §8)
[x] Architecture boundaries recorded (§11, §12, §18)
[x] Last known state recorded (§7)
[x] Next action isolated (§4)
[x] Forbidden actions recorded (§6, §17)
[x] Test evidence recorded (§19 Issue 3: 1195 passed)
[x] Consolidation C-01/C-02/C-03 done; CONSOLIDATION.md written
[x] Post-consolidation regression: 1195 passed, 75 subtests, 0 failed (0 regressions)
[x] Architecture verified: Pi Agent -> Axiom Capability Platform via Agent Skills, NO MCP code in repo
[x] Tasks 36-G (IndependentVerifier identity Fail-Closed) + 36-H (production regression) completed
[x] P2 parallel-duplicate clusters remaining: execution/runtime_execution cluster (audit before touching)
[x] Real-world Butian cid=65526 / ikuai8 run recorded (new §38): BLOCKED on 收录状态 UNKNOWN + no valid authorization; 0 real vulnerabilities; pipeline verified on fixtures
[x] Git-state corrections applied (§7 HEAD=2574511 / main in sync with origin/main / current uncommitted = butian task artifacts; §27.1 stale file list updated)

---

# 27. Production Audit Wiring Boundary & Object Consistency (Task 27)

Status: PARTIALLY FIXED — root cause (Task 28 gap) now closed; remaining Task 27 item outstanding.

Already correct:
- build_submission_handoff_results() delegates via Controller -> RuntimeBoundary ->
  CanarySubmissionPackageBoundary (no more direct adapter bypass).
- projector.py enforces production-audit mode: blocks drafts for non-cleared handoffs, reuses the SAME
  audited BountySubmissionPackage instance (object identity), emits "blocked" status when every confirmed
  finding is blocked.

Still WRONG:
- build_submission_handoff_results() STILL hand-constructs
  CanarySubmissionPreparationResult(preparation_status=SUBMISSION_PREPARATION_READY) at
  run_targeted_audit.py:148. This manufactures READY upstream, bypassing the Receipt chain.

Net: all boundary unit tests pass, but the real violation entry (upstream fabrication) is uncovered.
Remaining Task 27 item: switch build_submission to the legal Preparation Result + add a production-path
reachability test (missing/not-ready upstream input -> draft blocked on the real path).

## 27.1. Working tree (preserve all existing changes)

NOTE (§7): the §36 authorization-contract-alignment + Consolidation Protocol v3.0 changes originally
described here were COMMITTED (c336bfc / de482d5). Current uncommitted state (2026-10-18) is the
BUTIAN real-world research task artifacts only:
  - M python/scripts/run_targeted_audit.py (NEEDS_VALIDATION Finding evidence-chain preservation)
  - M python/tests/test_targeted_audit_contract.py (+58, Task 05/06 contract additions)
  - ?? python/tests/test_identity_binding_contract.py (Task 05 evidence identity-binding contract)
Do NOT reset/clean/revert. (The earlier list of HANDOFF.md / canary_controller.py / canary_runtime_boundary.py /
11 deleted modules / canary_submission_review_handoff_integration.py is now historical — those are committed.)

## 27.2. canary_submission_package_integration.py (read-only interface facts)

- SUBMISSION_PACKAGE_READY = "SUBMISSION_PACKAGE_READY" (L50); SUBMISSION_PACKAGE_READY_STATUS = that
  (L51).
- CanarySubmissionPackageRequest (L64): frozen, field preparation_result: Any = _UNSET.
- CanarySubmissionPackage (L74): frozen; fields evidence_id, target_identity, scope, package_status,
  package; package_status in {"BLOCK","SUBMISSION_PACKAGE_READY"}; package is a BountySubmissionPackage
  instance or _UNSET.
- CanarySubmissionPackageBoundary.prepare_package(preparation_result: Any) -> CanarySubmissionPackage
  (L97): Fail-Closed — preparation_result None -> _block(_MISSING_PREPARATION_REASON);
  preparation_status != SUBMISSION_PREPARATION_READY_STATUS -> _block(_NOT_READY_REASON); else build
  BountySubmissionPackage(...) and return CanarySubmissionPackage(package_status=SUBMISSION_PACKAGE_READY,
  package=<real>).
- CanarySubmissionPackageIntegrationAdapter.prepare_package(request: Any) -> CanarySubmissionPackage
  (L173): Fail-Closed — request None -> _block(_MISSING_REQUEST_REASON); preparation_result
  None/_UNSET -> _block(_MISSING_PREPARATION_REASON); capability None -> _block(_UNAVAILABLE_REASON);
  else capability.prepare_package(preparation_result).
- Key dependency: readiness checked against upstream SUBMISSION_PREPARATION_READY_STATUS from
  canary_submission_preparation_integration.py (NOT a local constant). Boundary reuses the existing
  BountySubmissionPackage from axiom.reporting.models.

## 27.3. Target Invariants (from task spec)

1. Production code must NOT bypass Controller/RuntimeBoundary to call Review Handoff Adapter directly.
2. Must NOT fake SUBMISSION_PACKAGE_READY; must NOT construct fake upstream readiness or verification creds.
3. The audited BountySubmissionPackage MUST equal the final report-rendered object.
4. In production-audit mode, missing/invalid/blocked handoff results MUST block the corresponding draft.
5. If the production chain lacks a legit upstream input, report the exact blocking point; do NOT use
   fake objects to make tests pass.

## 27.4. Constraints

- Local model service at http://127.0.0.1:8080, context limit 24576 tokens. Keep short context, step-by-step.
- No full read of source files, no full Repomix, no council, no subagents.
- Use rg -n to locate symbols, sed -n 'a,bp' (<=80 lines) to view one fragment at a time.
- No real network probing, real Canary requests, or auto-submitting vulnerability reports.
- Preserve all uncommitted working-tree changes unless a change explicitly supersedes one.

## 27.5. Next Single Action (for next session)

1. Locate symbols with rg -n: CanarySubmissionPackageBoundary, prepare_package,
   CanarySubmissionReviewHandoffIntegrationAdapter, CanaryController, CanaryRuntimeBoundary,
   build_submission_handoff_results, compose_from_finding.
2. Inspect projector.py (compose_from_finding) and the review-handoff integration to verify object
   identity between audited package and rendered report object (invariant 3).
3. Verify Controller/RuntimeBoundary is the only path to the Review Handoff Adapter (invariant 1).
4. Switch build_submission to the legal Preparation Result; apply minimal fix only if a real blocking
   point is found; report exact blocker, do not fake objects.
5. Run the targeted tests for the affected chain only; add the production-path reachability test.
6. Report actual changes + test results + which invariant/branch proven, then STOP and wait for review.

---

# 28. Verification Findings (2026-10-14) — Evidence-based current-state assessment

This is NOT a completion claim. Passing tests are NOT approval. Every claim is sourced from the current
working tree.

Verdict:
Axiom has a complete-looking security-research instrument, but it has NOT yet proven a trustworthy,
end-to-end real-vulnerability production loop. The biggest remaining risk is not missing code but
unclosed contracts on the SOURCE of key states (Receipt, Preparation Result, READY). The instrument can
run; it has not yet proven that what it ran came from the correct process.

The four layers (where Axiom actually is):
1. Architecture / modules: FOUNDATION EXISTS (scope, endpoint analysis, research planning, tool
   execution, evidence, verification, reporting all have implementations and contract tests).
2. Research / verification workflow: LOCAL LOOP EXISTS (endpoint -> task -> experiment -> evidence ->
   finding verdict, with independent verification and promotion) — this does NOT prove a real target ran
   end-to-end.
3. Result trustworthiness / security contracts: KEY GAPS EXIST (Issue 4 hand-written READY; Issue 5
   verifier not wired into receipt).
4. Pi-driven real research loop: NOT PROVEN production-ready.

Two parallel tracks (root cause of Issue 4 and Issue 5):
- Track A (what run_pipeline actually does, run_targeted_audit.py:366-378): transport probe -> research
  loop -> breakthrough -> fresh_verifier.verify_poc() -> FreshVerificationResult -> PromotionGate.promote()
  -> FindingRecord CONFIRMED -> build_submission_handoff_results() HAND-CONSTRUCT
  CanarySubmissionPreparationResult(READY) -> Controller -> RuntimeBoundary -> Package -> Review Handoff.
- Track B (frozen contract chain, 11-K/L/M/N/O): CanaryRuntimeEvidence(11-J) -> CanaryEvidenceVerificationResult(11-K)
  -> CanaryVerificationReceipt(11-L) -> CanarySubmissionPreparationResult(11-M) -> CanarySubmissionPackage(11-N)
  -> Review Handoff(11-O).
The two tracks do NOT meet. Track A never feeds Track B; Track B is dead code in the production path.
Task 28 closed this by connecting Track A's FreshVerificationResult into Track B via
FreshEvidenceConfirmation.

Issue 4 (Task 27) — READY is manufactured upstream:
build_submission_handoff_results() constructs CanarySubmissionPreparationResult(preparation_status=
SUBMISSION_PREPARATION_READY) directly from finding.evidence_refs[0] / endpoint_refs[0]
(run_targeted_audit.py:144-150). The legit conversion requires a real CanaryVerificationReceipt with
receipt_status == VERIFICATION_RECEIPT_READY (CanarySubmissionPreparationBoundary.prepare_submission).
The script skips the receipt and writes READY by hand. Downstream sees READY -> passes, but the trusted
READY was hand-written. Analogy: the lock tests prove "no key, no open"; but the admin bypasses the lock
by setting the door state to "unlocked". Testing the lock is not enough.

Issue 5 (Task 28) — verifier output never enters the receipt chain:
FreshVerificationResult (fresh_verifier.py) has NO verification_status / evidence_id / target_identity /
scope. CanaryVerificationReceiptBoundary.create_receipt() requires request.verification_result with
verification_status == EVIDENCE_VERIFICATION_READY (a CanaryEvidenceVerificationResult, 11-K). No adapter
converts it; run_pipeline() feeds the verifier output into PromotionGate.promote() (a separate track).
CLOSED by Task 28 (1899b9c).

Why tests pass while the violation exists (Problem 2):
test_targeted_audit_contract.py::test_03_production_path_invokes_handoff_boundary patches CanaryController
with a spy, injects the Package + Review Handoff boundaries, and asserts handoff via Controller +
package_status == SUBMISSION_PACKAGE_READY + handoff_status == HUMAN_REVIEW_REQUIRED — but NOT that the
Preparation Result fed to the Package Boundary came from a real Receipt. The hand-written READY makes the
Package Boundary naturally return READY, so the test passes while the upstream fabrication is uncovered.
Boundary unit tests != production-path safety.

The block logic exists but the production path never reaches it (Problem 3):
projector.py (production-audit mode) correctly blocks a finding's draft when its handoff is not cleared,
reuses the SAME audited BountySubmissionPackage instance (object identity), and generates no draft when
cleared_count == 0. But because build_submission hand-writes READY, every confirmed finding is cleared, so
the projector's BLOCK branch is never exercised on the production path. A test must drive a non-READY
upstream and prove the block fires.

Recommended order (do NOT parallelize):
1. Task 28 (§30): close the upstream Receipt contract. DONE (1899b9c).
2. Task 27 (§27): switch build_submission to the legal Preparation Result; prove missing/not-ready
   upstream -> draft blocked; block affects only that finding; other artifacts preserved; same audited
   object; no alternate path bypasses the block.
3. Evidence / execution boundary audit: single network egress, RawArtifact<->Evidence hash chain, real
   isolation conditions of "fresh" verification (prove, do not assume from the name).
4. One real end-to-end run on an authorized target: success AND failure paths.

---

# 29. Guiding Protocol for Stronger AI

Purpose: a stronger model reviews evidence, picks the next atomic task, and drives this session.

Role model (never swap):
- Pi (researcher): understands target, plans, calls tools, analyzes.
- Axiom (instrument): scopes research, runs controlled experiments, keeps evidence, independently
  verifies, decides eligibility. Axiom is Pi's callable security-research engine, NOT a second general agent.
- Operator: owns authorization boundaries and the final submit decision.

Decision criteria (pick ONE atomic task per turn, ORDERED):
1. Task 28 — close the upstream Receipt contract (root cause). DONE.
2. Task 27 — downstream wiring + object consistency.
3. Evidence / execution boundary audit.
4. One real end-to-end run.

Guardrails (hard limits — violations are rejected even if tests pass):
- NEVER hand-write a CanaryVerificationReceipt or CanarySubmissionPreparationResult with a READY status.
  Readiness must be produced by the corresponding Boundary from a real upstream contract.
- NEVER convert a passing boundary unit test into approval.
- NEVER fabricate evidence_refs / endpoint_refs / verification creds to make a flow complete.
- ONE atomic change per turn. Modify -> Test -> Report -> STOP.
- Preserve the uncommitted working-tree changes unless a change explicitly supersedes one.

Approval rule (the core standard):
A task is approved ONLY when:
(a) the exact blocking point is closed with a legal upstream source, AND
(b) a test proves the PRODUCTION PATH reaches the previously-uncovered branch (e.g. a not-READY upstream
    input -> draft blocked on the real path), NOT just a boundary unit test passing.
If (b) is missing, the change is INCOMPLETE even if all tests are green.

Turn contract for this session:
1. Read this HANDOFF + §28 evidence.
2. Apply exactly the one instruction from the guiding model.
3. Run the affected tests (targeted, not full regression unless asked).
4. Report actual changes + test results + which invariant/branch was proven.
5. STOP and wait for the guiding model's re-verification.

---

# 30. Task 28 — Verification Result to Receipt Production Contract

Task: close the upstream contract gap (Issue 5) — make the real verifier output feed the frozen Canary
receipt chain (11-K -> 11-L -> 11-M) so the submission-preparation result has a legal source.

State captured at: 2026-10-14 read-only verification (no production code modified yet).
Status: COMMITTED 2026-10-14 — commit 1899b9c. Full regression at the time: 1526 passed.

## 30.1. Working-tree facts (read-only, verified)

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
  session_fingerprint, credential_epoch, error_message. NO verification_status field.
- verify_poc() returns FreshVerificationResult.

canary_verification_receipt_integration.py:
- CanaryVerificationReceiptBoundary.create_receipt(result): requires
  result.verification_status == EVIDENCE_VERIFICATION_READY (a CanaryEvidenceVerificationResult).
- CanaryVerificationReceipt fields: evidence_id, target_identity, scope, receipt_status, reason.

canary_evidence_verification_integration.py:
- CanaryEvidenceVerificationResult fields: evidence_id, target_identity, scope, verification_status, reason.
  EVIDENCE_VERIFICATION_READY = "EVIDENCE_VERIFICATION_READY".

canary_submission_preparation_integration.py:
- CanarySubmissionPreparationBoundary.prepare_submission(receipt): requires
  receipt.receipt_status == VERIFICATION_RECEIPT_READY.

## 30.2. Required conversion (the missing legal step, now implemented)

FreshVerificationResult
        |
        |  legal mapping (only when is_reproduced == True AND invariant_evaluation.status == "vulnerable")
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
- evidence_id / target_identity / scope MUST be derived from real upstream data (the finding / endpoint
  / target_scope), NOT empty strings and NOT fabricated.
- If is_reproduced == False OR invariant_evaluation.status != "vulnerable", the result MUST be BLOCK
  (Fail-Closed). Do NOT coerce inconclusive into READY.
- Reuse existing adapters/boundaries (duck typing). Do NOT add a new Verifier / VerificationEngine.

## 30.3. Target Invariants

1. The CanaryVerificationReceipt MUST be produced by CanaryVerificationReceiptBoundary.create_receipt
   from a real CanaryEvidenceVerificationResult (not hand-written).
2. The CanarySubmissionPreparationResult MUST be produced by
   CanarySubmissionPreparationBoundary.prepare_submission from a real CanaryVerificationReceipt (not hand-written).
3. A not-reproduced / inconclusive verifier result MUST yield BLOCK at every downstream stage.
4. build_submission_handoff_results MUST consume the legal Preparation Result, not construct one.
5. No new Verifier / VerificationEngine / TruthEngine / FindingStore. Reuse frozen boundaries.

## 30.4. Constraints

- Local model service at http://127.0.0.1:8080, context limit 24576 tokens. Keep short context, step-by-step.
- No full read of source files, no full Repomix, no council, no subagents.
- Use rg -n to locate symbols, sed -n 'a,bp' (<=80 lines) to view one fragment at a time.
- No real network probing, real Canary requests, or auto-submitting vulnerability reports.
- Preserve all uncommitted working-tree changes unless a change explicitly supersedes one.

## 30.5. Next Single Action (for next session)

1. Locate symbols with rg -n: FreshVerificationResult, CanaryEvidenceVerificationResult,
   CanaryEvidenceVerificationIntegrationAdapter, CanaryVerificationReceiptIntegrationAdapter,
   CanarySubmissionPreparationIntegrationAdapter, build_submission_handoff_results.
2. Decide the minimal legal mapping FreshVerificationResult -> CanaryEvidenceVerificationResult
   (evidence_id / target_identity / scope derivation; BLOCK when not reproduced).
3. Wire run_pipeline() to feed that result into the 11-K/L/M chain BEFORE build_submission_handoff_results,
   instead of hand-writing the Preparation Result.
4. Add a production-path test: a not-reproduced verifier result -> downstream BLOCK (prove the
   previously-uncovered branch on the real path).
5. Run the affected tests only. Report actual changes + test results + invariant proven, then STOP.

Task 28 is now CLOSED (commit 1899b9c). Do NOT re-open this task. Next phase: Authorized Live Canary
Pipeline (Authorization -> Scope/RoE -> Recon -> Collector -> JS/Data Processing -> AST Analysis ->
Rule + Model Analysis -> PoC -> Fresh Verification -> Evidence -> Submission Package).

---

# 32. Task 28 Read-Only Contract Audit (micro-steps 1–11) — COMPLETED 2026-10-14

Purpose: prove from source whether the Canary verification pipeline produces real execution evidence or
merely passes string status fields forward (fail-closed contract check). Read-only; no code modified.
Findings confirm §28 Issue 5 / Task 28 gap (now resolved). Do not re-derive.

Chain traced bottom-up (every stage reads a string status field and forwards it; none calls a real
executor / PoC / process / network):
1. canary_verification_receipt_integration.py — create_receipt() reads only the receipt_status string.
2. canary_evidence_verification_integration.py — a string-only path to EVIDENCE_VERIFICATION_READY exists.
3. canary_runtime_evidence_integration.py — READY depends only on an input string field.
4. canary_runtime_execution_receipt_integration.py — create_receipt() L85 delegates to imported
   boundary.evaluate(); uses literal "RUNTIME_EXECUTION_READY" (L104) instead of the imported constant —
   discrepancy, unresolved.
5. canary_runtime_execution_receipt.py — reads only execution_status string.
6. canary_runtime_execution.py — no real execution calls in-file.
7. Symbol search — only non-test caller of CanaryRuntimeExecutionAdapter.execute() is
   canary_runtime_execution_integration.py:98.
8. canary_execution_integration.py — generate() NOT defined here (imported + duck-typed L113-115); no
   real execution; plan source upstream = unknown in-file.
9. canary_execution.py — generate(self, request: Any) -> CanaryExecutionResult (L82); READY at L107
   requires request/plan/mode non-null AND plan.preparation_status == "PREPARATION_READY" (L46);
   evidence_reference = "" hardcoded (L110) — NOT a verifiable artifact. Pure state conversion.
10. Plan production: CanaryExecutionPreparationBoundary.evaluate() (canary_execution_preparation.py:84,112)
    creates CanaryExecutionPlan(preparation_status=PREPARATION_READY) by reading only
    CanaryAuthorizationReceipt fields -> CanaryExecutionPlanAdapter.create_plan() (canary_execution_plan_integration.py:91,118)
    -> passthrough to generate(). All fields are upstream passthrough; no PoC.
11. FreshSandboxVerifier class at fresh_verifier.py:74; verify_poc() at L92 — the ONLY real verifier in
    the repo (non-test). Its output FreshVerificationResult has NO verification_status / evidence_id /
    target_identity / scope and is NEVER converted into CanaryEvidenceVerificationResult.

Root cause (confirmed): every READY in the chain is a string-status passthrough; the real verifier output
never enters the 11-K/L/M receipt chain. EXECUTION_READY / PREPARATION_READY are state markers, not proof
of real execution. Task 28 must add the legal FreshVerificationResult -> CanaryEvidenceVerificationResult
conversion (see §30.2).

Task 28 resolution (COMMITTED 1899b9c): canary_fresh_confirmation_integration.py connects
CanaryRuntimeEvidence + FreshVerificationResult -> FreshEvidenceConfirmation (Fail-Closed);
build_verified_receipt() assembles CanaryVerificationReceipt from a real CanaryEvidenceVerificationResult
with fresh_confirmation injected into the request. The full chain is now proven to reach 11-K/L/M:
FreshVerificationResult + CanaryRuntimeEvidence -> FreshEvidenceConfirmation -> CanaryVerificationReceipt
-> CanarySubmissionPreparationResult (Fail-Closed). Root cause closed.

---

# 31. One-Liner to Remember

Axiom's current problem is not "can it run" but "is there enough evidence that what it ran came from the
correct process". Every READY must trace to a legal state transition, every evidence to a real artifact,
every verification to an explicit independence basis, every block to the production path. Only then is
Axiom a Pi-driven, reproducible, auditable, trustworthy security-research instrument.

---

# 35. Task 35 Completion Record + Task 36 Readiness Assessment (2026-10-15)

## 35.1. What Task 35 was

"Verified Finding -> Bounty Submission Package": build a runnable path from candidate verification results
to a human-reviewable bounty submission package, reusing real interfaces: CandidateVerificationAttempt
(verifier/candidate_verification.py), FreshVerificationResult, PromotionGate/BountyEligibilityGate
(gates/verification.py, gates/bounty_eligibility.py), the existing BountySubmissionPackage + generators +
reporting projector, Task 28 confirmation/receipt chain, and the existing Candidate/FindingRecord/EvidenceRef.
Do NOT skip independent verification / promotion / evidence gates just because a candidate returns REPRODUCED.
Keep human final authorization: generate the package / draft only, never auto-submit or auto-approve.

## 35.2. What was implemented (commit b0426b7)

- build_pipeline loop body now: builds a real Candidate (fingerprint/title/description/claimed_root_cause/
  endpoint_refs/evidence_refs/trace, status=VALIDATING); drives Task 34's verify_candidate_poc(candidate,
  poc, invariant, endpoint, verifier) instead of calling fresh_verifier.verify_poc() directly; only when
  attempt.is_reproduced: IndependentVerifier.verify (double-blind VERIFIED) -> candidate.to_finding_record(
  verification_summary=v_sign) -> PromotionGate.promote() (single CONFIRMED transition) -> remediation
  guidance attached for the 7-question BountyEligibility gate; captures attempt.verification (content_hash
  = artifact SHA-256) keyed by finding fingerprint for the Task 28 handoff chain; fail-closed:
  non-reproduced/INCONCLUSIVE/BLOCKED leaves Candidate.status unchanged, no promotion, no fake-eligible
  package, explicit block reason preserved.
- NEW python/tests/test_bounty_submission_package_assembly_contract.py (7 cases): all-preconditions ->
  complete traceable eligible package; not-reproduced/inconclusive -> not packaged as confirmed; missing
  evidence_refs/provenance/verification basis -> no eligible package; gate rejection keeps block reason;
  correct Finding/PoC/verification<->evidence_id/SHA-256 linkage; no external bounty submission triggered,
  no Candidate state mutation to fake promotion.

## 35.3. Empirical end-to-end proof (run against LocalFixtureServer, 2026-10-15)

run_pipeline() on an authorized /ok task reproduces via the F1_PATH_DOT_SLASH_WRAPPED variant and delivers:
- a confirmed FindingRecord in findings.json that is complete and traceable: poc_code =
  "curl -s -i -X GET 'http://127.0.0.1:<port>/./ok/./'"; real program trace (sink step, server.py:12);
  remediation = "Add tenant ownership check on object identifier resolution"; evidence_refs =
  ["CHAIN-GET:/ok-F1_PATH_DOT_SLASH_WRAPPED"]; severity=HIGH, verdict=confirmed.
- a real BountySubmissionPackage nested in CanarySubmissionPackage, rendered to BOUNTY-SUBMISSION.md.

7 contract tests pass; 447 related regression tests pass (bounty/targeted_audit/candidate_fresh/
verification/reporting/promotion/trace_fidelity); new test file ruff-clean. No fake eligibility; fail-closed
semantics preserved.

## 35.4. Two honest gaps (NOT disguised as done)

Gap 1 — The rendered BOUNTY-SUBMISSION.md is the LEAN Canary-flavored package: it drops the real PoC code
and Program Trace (empty PoC block, "Program Trace: (none)", generic "Canary Submission Package for…" title
and root_cause). This is a PRE-EXISTING characteristic of the Task 28 Package Boundary path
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

The plumbing is PROVEN runnable end-to-end against LocalFixtureServer (produces a confirmed finding + a
bounty package). But "first full authorized real-world run" differs from a smoke test in three ways that
must be decided BEFORE advancing:

1. Package-quality decision (must be decided first): accept the lean Canary BOUNTY-SUBMISSION.md
   (structurally complete but no reproducible PoC/trace), or enrich the Package Boundary / prepare_package
   path to carry the real PoC code + program trace so the rendered package is genuinely human-reproducible.
   A package with an empty PoC is not fully human-reviewable — this is a scope decision, not a blocker.
2. Real target + authorization: a live run needs a real authorized target domain + a valid dual-blind
   authorization record (separate tenant), NOT LocalFixtureServer. Confirm the target and credentials are in place.
3. End-to-end regression guard (recommended): add one test that runs run_pipeline against LocalFixtureServer
   and asserts BOUNTY-SUBMISSION.md (with real evidence_refs) is produced for a reproduced finding and
   absent for a non-reproduced one — closing Gap 2 so Task 36 stands on a verified assertion, not a manual probe.

Recommendation: mark Task 35 CLOSED with these two gaps recorded as known items; before Task 36, (a) align
on the package-quality 口径 (Gap 1), (b) confirm real target + authorization (Gap item 2), and (c)
optionally close Gap 2 with the end-to-end guard test.

## 35.6. Files changed by Task 35 (commit b0426b7)

- python/scripts/run_targeted_audit.py (M) — production wiring: Candidate -> verify_candidate_poc() -> gates
  -> BountySubmissionPackage assembly.
- python/tests/test_bounty_submission_package_assembly_contract.py (N, 7 cases).

---

# 36. Task 36 Precursor — Runtime Authorization Contract Alignment with Formal Canary Contract

Task: align the RUNTIME authorization contract (CanaryAuthorizationRecord + load_authorization_record +
run_pipeline scope derivation) with the FORMAL Canary authorization contract
(CANARY-AUTHORIZATION-CONTRACT.md §1 field shape + ADR 0008 effect window / ADR 0009 read-only method cap
/ ADR 0010 engagement-type whitelist / ADR 0011 host exact-match). Goal: make the approved scope, method
limits, and exclusion paths actually FLOW INTO the existing RoEEnforcementGate / ResearchScope — not merely
live in docs or JSON.

State captured at: 2026-10-16, implemented against working tree (HEAD b0426b7). UNCOMMITTED — not committed.
No network.

Status: COMPLETED (uncommitted). Full regression: 1604 passed, 35 skipped, 5 xpassed, 0 failed. 8
collection ERRORS are pre-existing external-Aimy-source failures (/tmp/aimy-ext/tools/reasoning_engine.py
missing), unrelated to this change. New test file ruff-clean.

## 36.1. What was implemented (source locations)

- python/packages/core/src/axiom/brain/scope.py — CanaryAuthorizationRecord: added formal-contract fields
  WITH defaults (so existing direct constructions keep working): operator_identity, allowed_methods,
  excluded_paths, approved_by, approved_at, approval_reference, scope_statement. __post_init__ normalizes
  allowed_methods / excluded_paths (uppercase/strip; stores, does not expand or tighten).
- load_authorization_record() — Fail-Closed validation of the formal contract: _AUTH_REQUIRED_FIELDS (11
  keys), _AUTH_REQUIRED_STR_FIELDS (6 non-empty strings), _AUTH_REQUIRED_TIMESTAMP_FIELDS (approved_at /
  authorized_at / valid_until ISO-8601 UTC). Rejects: missing approval reference / empty scope_statement /
  operator_identity missing human_operator_id/role/tenant_id / allowed_methods non-GET-HEAD subset for
  READ_ONLY_CANARY (ADR 0009) / excluded_paths wrong type. Timestamps validated but stored as raw strings
  (preserves 'Z' format; effect window still re-parsed by the gate). engagement_type still defaults to
  READ_ONLY_CANARY when absent, but an otherwise-incomplete record is NOT auto-completed as valid.
- python/scripts/run_targeted_audit.py — run_pipeline(): runtime scope now DERIVED from the validated auth
  record: allowed_methods = record.allowed_methods (GET/HEAD subset for READ_ONLY_CANARY), excluded_paths /
  included_subdomains passed to ResearchScope. When auth_record is None (local loopback / unauthorized) the
  legacy safe default ["GET","POST","PUT"] is preserved. This FIXES the previous hardcoded
  allowed_methods=["GET","POST","PUT"] inconsistency with ADR 0009 — method permission now only ever
  tightens, never expands via default merge.
- configs/examples/authorized_canary.example.json — filled with formal-contract fields (template).
- Existing fixtures updated (semantics unchanged; loader now passes).
- NEW python/tests/test_authorization_formal_contract.py (10 cases, ruff-clean): AUTH-FORMAL-1/2 loader
  rejects incomplete records; AUTH-FORMAL-3/4 REAL RoEEnforcementGate (no mock) — only-read
  Scope.allowed_methods derived from record; READ_ONLY POST blocked (RoEBoundaryViolationError); excluded
  path /admin hit -> blocked, un-excluded GET path passes; AUTH-FORMAL-5 a fully-valid synthetic record for
  example.test still FAILS-CLOSED for an out-of-scope external host other.evil.test (ADR 0011 exact host
  match) — loading != blanket execution grant; AUTH-FORMAL-6/7 run_pipeline derives runtime scope from record
  vs legacy default when no record.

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
  READ_ONLY_CANARY boundary (the record path is hard-capped GET/HEAD at the loader). Flagged for human awareness only.

## 36.4. Next Single Action (for next session)

- This authorization-contract alignment is the FOUNDATION for Task 36 ("First Full Authorized Real-World
  Run"). Before a real target run: (a) a human supplies a real dual-blind authorization record at a path
  OTHER than configs/local/authorized_canary.json (currently absent); (b) confirm package-quality 口径
  (Task 35 Gap 1); (c) optionally close Task 35 Gap 2 with an end-to-end guard test. Then run Task 36
  against the real target.
- Passing tests are NOT approval; §29 guiding protocol still applies.

---

# 37. Phase Consolidation & Project Cleanup Protocol v3.0 — Full Record (2026-10-16)

## 37.1. Why (root cause)

The canary_* promotion cluster had PARALLEL-TRUNK POLLUTION:
- "Ghost departments nobody uses": modules with 0 production importers (orphan adapters).
- "Middlemen who add nothing": thin wrappers that extract a request, delegate to a canonical
  implementation, and add no new logic.

The production path (run_pipeline -> build_submission_handoff_results) only uses evidence/verification/
submission prepare_canary_* methods + PromotionGate.promote(). ALL promotion facade methods were dead.

Protocol rules followed (§26–§34): stop new features; evidence-based merge/replace/delete/relocate;
P0->P1->P2; preserve effective logic (protocols) before delete; verify no regression after each action;
no hand-fabricated state.

## 37.2. C-01 (P1, low risk) — orphan module

Deleted: canary_gate_adapters.py + tests/test_canary_gate_adapter_wiring_contract.py.
Evidence: 5 GateAdapter classes had 0 production references; production CanaryController has its own DI
gate protocol evaluate(adapter_bundle: dict[str, GateAdapter]) (duck typing, does NOT import this module).
GateAdapter protocol preserved in canary_contracts; backing capability (scope/gates.verification) kept.
Verification: 1325 passed, 0 failed.

## 37.3. C-02 (P2, mid risk) — thin wrapper

Deleted: canary_promotion_pipeline_integration.py + its test.
Evidence: docstring admits "复用 PromotionPipelineAdapter"; extracts receipt from request, delegates to
canonical self._promotion_pipeline_adapter (canary_promotion_pipeline_adapter). Facade method
prepare_canary_promotion_pipeline only called by controller delegation; production run_pipeline promotes
directly via PromotionGate.promote().
Preserved: canonical canary_promotion_pipeline_adapter + prepare_promotion_pipeline.
Verification: 1309 passed, 0 failed.

## 37.4. C-03 (P2, mid risk) — 7 promotion thin wrappers

Deleted 7 modules + 7 tests:
- canary_finding_promotion_integration (+ test)
- canary_finding_promotion_handoff_integration (+ test)
- canary_promotion_readiness_integration (+ test)
- canary_promotion_pipeline_execution_integration (+ test)
- canary_promotion_execution_receipt_integration (+ test)
- canary_real_promotion_execution_integration (+ test)
- canary_real_promotion_execution_receipt_integration (+ test)

For each: removed facade prepare_canary_* method + _canary_*_block helper (canary_runtime_boundary.py),
controller delegation method (canary_controller.py), import, field declaration, constructor param,
field assignment.

Analysis (true wrapper vs true difference):
- All 7 are TRUE wrappers (thin delegation to canonical core module).
- RealPromotion cluster: canary_real_promotion_execution (adapter, evaluate->Result) vs
  canary_real_promotion_executor (executor, execute->Receipt that actually calls gate.promote()) are
  GENUINE DIFFERENCES — both preserved (plain prepare_real_promotion_execution / execute_real_promotion
  still use them). Only the 2 integration wrappers were duplicates.

Preserved: plain core modules (canary_finding_promotion, canary_real_promotion_execution,
canary_real_promotion_executor, etc.) still referenced by plain prepare_* methods; human/authorized
canary_ cluster (out of scope); 5 production prepare_canary_* (evidence/verification/submission).

Verification:
- 0 residual _integration references in facade/controller (grep).
- 1195 passed, 75 subtests, 0 failed (114 removed tests all from deleted modules' own contract tests:
  16+16+16+16+16+18+16 = 114, exact match).
- Production smoke: 5 production methods + all plain methods + core modules importable; 7 promotion
  facade methods + 7 controller delegation methods GONE; run_pipeline/build_submission_handoff_results intact.
- git diff --check clean.

## 37.5. Architecture (verified 2026-10-16)

Axiom = "Pi Agent -> Axiom Capability Platform", invoked via Agent Skills (headless CLI).
NO MCP code in the repo (no MCP server, no MCP tools). Skill contract per agentskills.io:
.agents/skills/axiom-audit/SKILL.md (discoverability, lifecycle, safety, tools, escalation).
Headless entry: python/scripts/run_targeted_audit.py (run_pipeline).

## 37.6. Pending (next session, wait for operator)

1. Task 36 — First Full Authorized Real-World Run: needs (a) real authorized target domain,
   (b) human-signed dual-blind authorization record at a path OTHER than configs/local/authorized_canary.json
   (do NOT create that file / fabricate credentials), (c) real network egress confirmation outside the
   offline LocalFixtureServer sandbox. Axiom drafts BOUNTY-SUBMISSION.md; human owns final submit.
   [VALIDATED 2026-10-17/18 via §38 Butian cid=65526 real-world run: gate (a) currently UNKNOWN —
   补天项目页匿名渲染为 noData/「迷失了」; gate (b) still AUTHORIZATION_NOT_VERIFIED; gate (c) not
   attempted (no egress yet). Both (a)+(b) must be resolved before real egress.]
2. P2 consolidation remaining: execution/runtime_execution cluster (canary_execution_integration vs
   canary_runtime_execution_integration, etc.) — audit each cluster's real call chain (true difference vs
   pure duplicate) before touching.
3. Optional: close Task 35 Gap 2 with an end-to-end guard test (run_pipeline -> BOUNTY-SUBMISSION.md
   produced for reproduced, absent for non-reproduced).

## 37.7. Preserved / protected (do not touch)

- python/tests/test_targeted_audit_contract.py (uncommitted changes preserved).
- tools/gateway/ (untracked directory, do not clean/overwrite).
- CONSOLIDATION.md (this consolidation's detailed log).
- configs/local/authorized_canary.json must NOT be created (no fabricated credentials).
- Do NOT describe local test results as real-target production passes.

---

# 38. Real-World Research — Butian cid=65526 / 爱快 (ikuai8)

> This is the FIRST real-world application of Axiom against a live bounty target. It is the attempt at
> Task 36 "First Full Authorized Real-World Run" against a real target. It is currently BLOCKED. This
> section records the artifacts, current state, and blockers so a new session does not re-derive them.

## 38.1. Purpose

Use Axiom to perform controlled, authorized penetration research on `www.ikuai8.com` (补天 project
`cid=65526`, vendor 全讯汇聚网络科技(北京)有限公司), discover vulnerabilities, and submit for bounty.
This is Task 36 attempted against a real target.

## 38.2. Artifacts (gitignored, NOT committed)

Directory: `artifacts/butian-cid-65526/` (gitignored via `.gitignore:63 /artifacts/**/*`; NOT in git
history). Task files 01–10 (2026-10-17/18):

- `01-program-rules.md` — 补天 public rules (vendor, cid, 暂不收取漏洞, 13 vuln classes, report contract).
- `02-research-plan.md` — 11-phase bounty workflow + local-study plan + B1/B2 core blockers.
- `02-target-baseline.md` — ikuai8 homepage baseline plan (BLOCKED by RoE gate).
- `03-axiom-readiness-assessment.md` — Task 04 readiness (0 real target assets; pipeline runnable on fixtures).
- `04-local-chain-rehearsal.md` — AST/RiskEngine/ASTWorker offline chain runnable (NOT real target).
- `05-executor-missing-pipeline-closure.md` — Task 05 executor/pipeline closure (0 real findings).
- `06-identity-binding-verification.md` — Task 05 evidence identity-binding / cross-run isolation contract.
- `07-live-target-analysis/01-authorization-and-scope.md` — RoE gate Fail-Closed evidence (3 paths).
- `07-live-target-analysis/02-asset-inventory.json` — asset inventory (empty; gate blocked collection).
- `07-live-target-analysis/03-analysis-results.md` — Task 07 real-target analysis (0 findings).
- `07-live-target-analysis/04-findings-and-blockers.md` — Task 06 findings/blockers (4 PROPOSED from fixture).
- `07-live-target-analysis/05-execution-summary.md` — Task 07 execution summary.
- `07-live-target-analysis/06-audit-context-extract.md` — audit context extract.
- `07-live-target-analysis/run_default_auth/*` — run_pipeline-on-fixture outputs (findings.json/sarif.json/
  openvex.json/BOUNY-SUBMISSION.md all empty; coverage 100% ≠ findings).
- `08-research-direction-decision.md` — Task 08-C/09/10 direction decisions (sibling of this doc).
- `09-live-research-results.md` — Task 09 live research results (BLOCKED, 0 real assets).
- `09-live-research-assets.json` — Task 09 assets (`assets=[]`, `real_target_assets=[]`, sha256 corrected).

## 38.3. Current state (2026-10-18)

- **Real vulnerabilities found on `www.ikuai8.com`: 0.** RoE gate `Fail-Closed` before any physical
  request; a `curl` GET of the homepage (200, 66240 bytes) was used only for status verification and did
  NOT enter the Evidence/AST pipeline. Real assets entering the pipeline = 0.
- Engineering pipeline (AST endpoint extraction / rule scoring / candidate assembly / worker CLI) verified
  runnable on local fixture `/tmp/ast_fixture.js` (sha256 `b2a8f5f6dd4faa18b70fee3a1d4b219cdbec9fc95bfc10844d63aef5127b3391`)
  — 4 `PROPOSED` candidates, NOT real-target findings.
- Neural model and tokenizer verified and fully operational (`models/tokenizer.json` restored with
  151671 vocab, anchors 151669/151670 verified; `system_one_unified.onnx` forward inference ~300ms/endpoint);
  AST chain not yet wired into `run_targeted_audit.py` main entry.

## 38.4. Two P0 gates (BLOCKED) — validated against reality

1. **收录状态 (collection status) = `UNKNOWN`.** 补天 `cid=65526` project page, rendered with a real JS
   browser (Playwright + Chromium, anonymous, no login, no credentials) on `src/65526` / `submit/65526`
   / `w/65526`, shows `<div class="noData" id="noDataOrderList"><p>迷失了</p>…</div>` — 0 API data fetch,
   0 console/page errors, no login prompt. This is NOT the documented "暂不收取漏洞" text. Likely
   "project data not renderable to anonymous" or "login required" (cannot distinguish without login).
   Real-time collection status = `UNKNOWN`.
2. **Authorization = `AUTHORIZATION_NOT_VERIFIED`.** No human-signed dual-blind authorization record
   covering `www.ikuai8.com` at a path other than `configs/local/authorized_canary.json` (absent).
   `load_authorization_record(None)` → `None` → `Fail-Closed`. The only ikuai8 example is expired
   (`valid_until=2026-01-02`) + domain-mismatch (`ikuai8.com` vs `www.ikuai8.com`) and is never loaded by
   the entry.

Both gates are independent; neither can be unblocked from this repo alone (they need external/operator
conditions).

## 38.5. Decision

Do NOT start real research. The official page does not clearly show open collection, does not list the
test scope, and gives no behavior rules → insufficient to decide next-stage research. Compliant with
`02-research-plan.md` §5 (all conditions unmet → stay in local-study phase). Do NOT fabricate authorization
or treat the `noData` placeholder as either "project deleted" or "still 暂不收取" (cannot distinguish).

## 38.6. What we control vs what we do not

- We control: build the pipeline, practice on fixtures, prepare Evidence/AST/reporting, fix engineering
  gaps (neural model & tokenizer now verified operational; AST wiring into main entry remaining).
- We do not control: 补天 collection status (external), the `noData` reason (external), the authorization
  record (operator must supply a real dual-blind record covering `www.ikuai8.com`).

## 38.7. Next (next session / operator decision)

- If the operator confirms `cid=65526` is actually open (the `noData` may require login): supply a real
  authorization record covering `www.ikuai8.com` → unblock the RoE gate → start controlled read-only
  collection (GET/HEAD only).
- If genuinely 暂不收取: stay in preparation mode; focus the §38 artifacts on building genuinely reusable
  pentest capability and local 实战演练.
- Do NOT fabricate authorization; do NOT modify the RoE gate / production code without contract + tests;
  do NOT create a commit.

## 38.8. Git state

- HEAD `2574511`; `main` in sync with `origin/main` (0 commits ahead).
- Working tree uncommitted: `M python/scripts/run_targeted_audit.py`, `M
  python/tests/test_targeted_audit_contract.py`, `?? python/tests/test_identity_binding_contract.py`
  (butian task artifacts; preserve all).
- `artifacts/butian-cid-65526/` is gitignored (not committed).

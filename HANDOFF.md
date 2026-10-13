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

Phase 11-N completed.

Current State:

Contract pipeline construction completed through submission preparation boundary.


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

11-N


Commit:

540a94d

[FACT]

Phase 11-N commit message:

CanarySubmissionPackageIntegrationContract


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




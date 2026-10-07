\
# AI Development Handoff Specification

> **Document Type:** Cross-session AI Engineering State Snapshot / Recovery Contract
>
> **Project:** Axiom
>
> **Purpose:** This document is the authoritative handoff snapshot for recovering the current Axiom engineering state after context loss. It is not a meeting summary and not a README.
>
> **Generated:** 2026-10-07 (Asia/Tokyo date; exact generation time not asserted)
>
> **Important authority rule:** Direct production source and test evidence outrank design prose; frozen ADR/architecture decisions outrank roadmap prose; roadmap/HANDOFF text must never override newer executable evidence.

---

## 0. Handoff Metadata

| Item | Value | Level | Evidence / Notes |
|---|---|---|---|
| Project | Axiom | [FACT] | Current project identity |
| System role | Security research capability platform for Pi Agent | [DECISION] | Current project architecture |
| Product shape | Headless, process-oriented; no GUI/Tauri/React mainline | [DECISION] | Architecture constitution |
| Snapshot date | 2026-10-07 | [FACT] | Current session date |
| Current branch | `main` | [FACT] | User-returned Git audit |
| Current HEAD | `01a4d361b6c390936a17d14c14085c946b7da544` | [FACT] | User-returned Git audit |
| `origin/main` | `488ac16e4960807de62773187a30030dd4f49986` | [FACT] | User-returned Git audit |
| Branch divergence | HEAD is 1 commit ahead of `origin/main` | [FACT] | User-returned Git audit; 488ac16 is direct parent |
| Worktree | DIRTY | [FACT] | User-returned `git status --short` audit |
| Current D6 state | GREEN for the focused D6/RoE contract set | [FACT] | `13 passed` D6 + `17 passed` combined D6/RoE |
| Current main blocker | None inside the just-closed destructive self-grant contract; broader live-canary release still has open verification/provenance work | [DERIVED] | See Open Issues |
| Current objective | Preserve and certify the D6 fail-closed authorization boundary, then return to planned aimy research intake | [DECISION] | Current collaboration state |
| Current next single action | Reconcile the final `HANDOFF.md` into the repository only after reviewing the existing dirty worktree composition; do not begin aimy integration yet | [TODO] | This artifact is the intended content; repository write is still a separate executor action |
| Reproducibility level | CONDITIONALLY REPRODUCIBLE | [DERIVED] | Focused tests and HEAD are known; full post-change monorepo regression and clean-worktree state are not yet re-certified |
| Secrets | Not stored here | [DECISION] | Use environment injection / redacted fixtures |

---

## 1. Project Identity

### 1.1 Mission

Axiom is a deterministic, evidence-first security research capability platform intended to operate under Pi Agent orchestration.

The intended separation of responsibilities is:

```text
Pi Agent / reasoning layer
        ↓
plan / hypothesis / intent
        ↓
Axiom controlled research capability
        ↓
Capability + RoE gates
        ↓
single physical network path
        ↓
canonical evidence
        ↓
Truth Oracle
        ↓
verification / promotion
        ↓
human review
        ↓
manual submission
```

The system is deliberately designed so that an LLM can propose hypotheses, plans, transformations, or reports, but cannot manufacture technical truth.

### 1.2 Engineering philosophy

[DECISION]

- Evidence beats prose.
- A test passing does not by itself prove architecture compliance.
- Code existing does not by itself prove the architecture.
- Technical truth belongs to the physical execution/evidence/Oracle/verification chain rather than to report projections or model output.
- Live network execution requires explicit authorization and a capability/RoE boundary.
- Track A offline fixtures and Track B authorized live research remain separate.
- CONFIRMED is a gated state, not a descriptive label.
- Human approval remains the final submission authority.

---

## 2. Current Mission

### 2.1 Mission state

The project is in a **pre-live-canary safety closure / stabilization state**, not in a “scan as much as possible” state.

The immediate safety concern found during D6 archaeology was that the standard CLI authorization JSON exposed a boolean `allow_destructive`. Before the fix, a user could write:

```json
{
  "allow_destructive": true
}
```

and obtain a scope containing destructive methods without an independently trusted destructive approval source.

That behavior is now fail-closed.

### 2.2 Current state machine position

```text
Previous D6 RED
    ↓
RED: self-authored allow_destructive=true enabled DELETE
    ↓
GREEN: AuthorizationPrerequisiteError before ResearchScope construction
    ↓
Focused regression PASS
    ↓
CURRENT STATE: D6/RoE focused safety contract GREEN
    ↓
NEXT: HANDOFF/provenance stabilization
    ↓
FUTURE: aimy A0/A1 intake
```

The project must not jump directly from this point into live target execution merely because the focused tests are green.

---

## 3. Current Objective

### CURRENT OBJECTIVE

**Maintain the fail-closed D6 live-canary authorization boundary and finish repository-state/document provenance reconciliation before starting the next research-capability workstream.**

The objective is intentionally narrower than “finish Axiom” or “integrate aimy.”

### What is already locked by evidence

[FACT]

The destructive self-grant path is blocked before `ResearchScope(...)` construction.

Current observed control flow:

```text
standard --authorization-record JSON
        ↓
parse/load authorization
        ↓
if allow_destructive=true
        ↓
AuthorizationPrerequisiteError
        ↓
STOP
        ↓
ResearchScope is not constructed
        ↓
DELETE-enabled scope cannot exist through that path
```

The focused D6 + RoE contract is green:

```text
D6 contract:   13 passed / 0 failed
D6 + RoE:      17 passed / 0 failed
```

---

## 4. Next Single Action

### NEXT SINGLE ACTION

**Have the project executor reconcile the final repository `HANDOFF.md` with the dirty worktree, preserving the verified D6 GREEN state while clearly separating unrelated/document-relocation changes.**

This is one logical action: make the repository handoff file match the validated current state.

### Why this is the next action

[DERIVED]

A new AI cannot safely resume from a handoff that simultaneously says “D6 RED/BLOCKED” and has a HEAD containing the destructive fail-closed fix.

The current worktree also contains unrelated document relocation/history work and untracked authorization-loader artifacts. Those must not silently become part of a “just the D6 fix” narrative.

### Not part of this action

- Do not integrate aimy.
- Do not add a destructive approval protocol.
- Do not run a live external scan.
- Do not refactor transport/oracle/promotion layers.
- Do not commit unrelated documentation moves just to make the tree look clean.

---

## 5. Current Scope

### 5.1 Production code scope

Current safety-focused modules:

```text
python/packages/core/src/axiom/brain/scope.py
python/scripts/run_targeted_audit.py
```

Primary concerns:

```text
CanaryAuthorizationRecord
ResearchScope
RoEEnforcementGate
AuthorizationPrerequisiteError
authorization JSON loader
live-canary CLI binding
destructive-method capability selection
```

### 5.2 Test scope

Primary current D6 contract:

```text
python/tests/test_d6_live_canary_negative_contract.py
```

Related RoE contract:

```text
python/tests/test_roe_enforcement_gate_contract.py
```

Additional authorization loader test currently exists as untracked worktree content:

```text
python/tests/test_authorization_loader_contract.py
```

That loader test is useful evidence but is **not yet part of the committed HEAD**.

### 5.3 Configuration scope

Current related configuration/example:

```text
configs/examples/authorized_canary.example.json
```

This file is currently untracked according to the latest Git audit.

### 5.4 Architecture layers in scope

```text
authorization target
    ↓
Scope / RoE
    ↓
Capability boundary
    ↓
Tool Gateway
```

The current change does not require changes to:

```text
HttpTransport
CurlToolAdapter
Truth Oracle
FreshVerifier
IndependentVerifier
PromotionGate
BountyEligibilityGate
Rust Supervisor / IPC
Node agent harness
```

---

## 6. Out of Scope

The following are explicitly out of scope for the current objective:

### 6.1 No aimy integration yet

[DECISION]

Aimy is a future research-capability supplier / attack-knowledge source, not a second scanner or second network executor.

Do not port its physical network execution architecture into Axiom.

### 6.2 No second network path

Never introduce:

```text
requests.Session
direct requests
raw socket network probes
browser-native network execution
arbitrary subprocess network tools
parallel executor that bypasses the canonical transport
```

The canonical physical path remains:

```text
HttpTransport
    ↓
CurlToolAdapter
    ↓
curl subprocess
```

### 6.3 No invented destructive approval protocol

[UNKNOWN]

The architecture requires an independently authorized destructive approval, but the current data model does not yet define a trusted approval artifact/signature/issuer/second-factor protocol.

Do not invent those fields merely to make a test convenient.

### 6.4 No live production target execution

Current focused test evidence is local/offline. A live external target requires the full authorization/RoE/capability boundary and separate operational approval.

### 6.5 No broad refactor

Do not use this state as a reason to refactor:

```text
IPC
agent framework
Node runtime
transport
truth pipeline
reporting
directory structure
package layout
```

### 6.6 No GUI work

Desktop UI is not part of the security research mainline.

### 6.7 No performance optimization

Concurrency/rate-control design is a separate concern from the current authorization safety closure.

---

## 7. Last Known Good State

## 7.1 Most recent focused known-good state

[FACT]

Date: 2026-10-07 (session date; exact test execution timestamp not retained here)

```text
Command:
uv run --group dev pytest -q \
  tests/test_d6_live_canary_negative_contract.py \
  tests/test_roe_enforcement_gate_contract.py

Result:
17 passed / 0 failed
```

D6-only result:

```text
13 passed / 0 failed
```

### 7.2 Behaviors verified

[FACT]

The focused regression proves, at minimum, that:

- required authorization contracts remain exported;
- live canary defaults remain read-only;
- destructive verbs are blocked by default;
- out-of-scope targets are blocked;
- excluded canary paths remain blocked;
- valid read-only authorization can pass the relevant RoE gate;
- authorization/domain mismatch remains blocked;
- standard authorization JSON with `allow_destructive=true` is rejected before `ResearchScope` construction;
- the self-grant regression records no DELETE-enabled scope creation.

### 7.3 Historical broad baseline

[FACT, historical baseline]

Before the latest D6-focused edits, the project had a broader offline baseline reported as:

```text
Python: 248 passed
Rust:   15 passed
Ruff:   0 errors / 0 warnings
Node:   smoke test passed
```

This is a **historical recovery anchor**, not a current post-change full-regression certification.

A new AI must not state “the entire monorepo is currently green” solely from this historical baseline.

### 7.4 Current worktree state

[FACT]

The worktree is dirty.

The latest audit reported:

```text
HEAD = 01a4d361...
branch = main
origin/main = 488ac16...
HEAD ahead by = 1 commit
```

Tracked modifications include:

```text
HANDOFF.md
docs/ai/*.md               # one or more deleted markdown files; exact set not fully enumerated in the audit
python/packages/core/src/axiom/brain/scope.py
python/scripts/run_targeted_audit.py
python/tests/test_d6_live_canary_negative_contract.py
```

Untracked files include:

```text
configs/examples/authorized_canary.example.json
docs/AXIOM-ARCHITECTURE-DECISIONS.md
docs/AXIOM-ROADMAP.md
docs/GPT分析报告：aimy定位和拿主意.md
python/tests/test_authorization_loader_contract.py
```

Important provenance fact:

```text
The destructive fail-closed code itself is already in HEAD 01a4d36.
```

Therefore the current uncommitted `run_targeted_audit.py` change is primarily the authorization-loader relocation/import work, not the destructive fail-closed fix itself.

---

## 8. Completed Work

| Item | Status | Evidence | Files | Notes |
|---|---|---|---|---|
| D6 missing live authorization must fail closed | DONE | Focused D6 test passed | `scope.py` / D6 test | External scope with missing auth no longer bypasses authorization prerequisite |
| D6 error precedence preservation | DONE | 7/7 at earlier focused stage; current 17-test combined regression still green | `scope.py` / RoE tests | Order remains Host Scope → Method/Destructive → Excluded Path → Live Authorization |
| CLI authorization-record input | DONE in current implementation | Focused auth tests passed; CLI accepts `--authorization-record` | `run_targeted_audit.py`, `scope.py`, tests | Loader contract is partly uncommitted in current worktree |
| Read-only live-canary method policy | DONE | D6 focused tests passed | `run_targeted_audit.py` | Standard record does not automatically expose DELETE |
| Destructive self-grant fail-closed | DONE | 13 D6 + 17 combined focused tests passed | `run_targeted_audit.py`, D6 test in HEAD | `allow_destructive=true` from standard JSON raises `AuthorizationPrerequisiteError` before Scope creation |
| DELETE-enabled Scope prevention on self-grant | DONE | Spy captured no Scope on rejection | D6 negative test | No silent downgrade to read-only |
| Git provenance reconciliation | DONE | HEAD/branch/origin relationship directly checked | Git state | HEAD is one commit ahead of origin/main |
| Aimy architectural archaeology | DONE as research input | Dedicated analysis/report exists as untracked document | `docs/GPT分析报告：aimy定位和拿主意.md` | Research-only; no aimy code modified |
| Final HANDOFF artifact | DONE in this session | This file | `HANDOFF.md` artifact | Repository installation is a separate executor action |

### 8.1 Destructive Green evidence chain

```text
RED:
self-authored allow_destructive=true
→ DELETE became enabled

ROOT CAUSE:
standard authorization record contained an untrusted boolean
with no independent destructive approval provenance

GREEN:
if auth_record is not None and auth_record.allow_destructive:
    raise AuthorizationPrerequisiteError(...)

PLACEMENT:
raise occurs before ResearchScope(...)

OBSERVATION:
captured Scope state remains empty / not created

REGRESSION:
D6 = 13 passed
D6 + RoE = 17 passed
```

---

## 9. Changed Files

## 9.1 Added

### Current worktree, untracked

```text
configs/examples/authorized_canary.example.json
docs/AXIOM-ARCHITECTURE-DECISIONS.md
docs/AXIOM-ROADMAP.md
docs/GPT分析报告：aimy定位和拿主意.md
python/tests/test_authorization_loader_contract.py
```

Classification:

- authorization example: related to D6 authorization contract;
- root-level architecture/roadmap docs: document-structure work, not runtime code;
- aimy report: research/documentation only;
- loader contract test: related to authorization loader, but outside the original D6 test file.

### Current artifact

```text
HANDOFF.md
```

This artifact is the cross-session engineering state snapshot. The copy generated in this session is available outside the project worktree and must be installed into the repository by the project executor.

## 9.2 Modified

```text
python/packages/core/src/axiom/brain/scope.py
python/scripts/run_targeted_audit.py
python/tests/test_d6_live_canary_negative_contract.py
HANDOFF.md
```

### Important provenance detail

The fail-closed destructive authorization change is already present in HEAD `01a4d36`.

The working-tree `scope.py` change adds/moves the authorization loader and does not modify the existing `ResearchScope`/RoE contract.

The working-tree `run_targeted_audit.py` change imports the loader rather than keeping a duplicate local loader.

## 9.3 Deleted

The latest audit reports deletions under:

```text
docs/ai/*.md
```

The exact set of deleted files was not fully enumerated in the returned audit.

Do not assume those deletions are part of D6.

## 9.4 Moved / relocated

[FACT / PARTIALLY KNOWN]

The current worktree contains root-level:

```text
docs/AXIOM-ARCHITECTURE-DECISIONS.md
docs/AXIOM-ROADMAP.md
```

while prior paths included:

```text
docs/ai/AXIOM-ARCHITECTURE-DECISIONS.md
docs/ai/AXIOM-ROADMAP.md
```

This appears to be documentation relocation/history work.

The exact intended final path contract is not independently re-certified here.

## 9.5 Structure Contract

[DECISION]

Do not casually reorganize these boundaries:

```text
crates/                  Rust workspace / system core / supervisor / IPC
python/                  Python uv workspace / research logic
python/packages/core/src/ Axiom Python production core
python/tests/            Python behavior and contract tests
python/scripts/          executable production scripts
node/                    Node workspace / agent-side tooling
configs/                 declarative configuration
data/                    target / research data
models/                  model artifacts / metadata
artifacts/               generated reports / research artifacts
docs/                     durable architecture / ADR / roadmap / research docs
tools/                    durable project tooling
tmp/                     temporary research and one-off verification work
```

Directory boundaries are engineering contracts, not suggestions.

---

## 10. Current Architecture

## 10.1 Monorepo topology

```text
Axiom
├── crates/                       Rust 2024 workspace, resolver 3
│   └── core/                     system orchestration / supervision / IPC
├── python/                       uv workspace
│   ├── packages/core/src/        Axiom production Python core
│   │   └── axiom/
│   │       ├── brain/
│   │       ├── evidence/
│   │       ├── findings/
│   │       ├── gates/
│   │       ├── graph/
│   │       ├── oracle/
│   │       ├── planner/
│   │       ├── recon/
│   │       ├── reporting/
│   │       ├── skills/
│   │       ├── tools/
│   │       ├── triage/
│   │       └── verifier/
│   ├── packages/core/tests/      package-local tests / smoke
│   └── tests/                    behavior / negative-contract / E2E tests
├── node/                         pnpm NodeNext TypeScript workspace
├── configs/                      configuration
├── data/                         research/target data
├── models/                       model assets / metadata
├── artifacts/                    outputs / reports
├── docs/                         durable documentation
├── tools/                        project tooling
└── tmp/                          temporary verification
```

### 10.2 Canonical truth lineage

[DECISION]

The intended evidence-first pipeline is:

```text
1. authorization target / Scope of engagement
        ↓
2. Skill / task match
        ↓
3. Capability Gate
        ↓
4. Tool Gateway
        ↓
5. Physical Execution
        ↓
6. Canonical Evidence
        ↓
7. Truth Oracle
        ↓
8. Candidate / Finding
        ↓
9. Fresh Verification
        ↓
10. Independent Verification
        ↓
11. PromotionGate
        ↓
12. CONFIRMED
        ↓
13. BountyEligibilityGate
        ↓
14. Submission Package
        ↓
15. Human Approval
        ↓
16. Manual Submission
```

Not every numbered historical diagram uses exactly the same stage count; the invariant is the causal ordering and single promotion edge, not cosmetic numbering.

### 10.3 Physical network path

[DECISION]

Only one actual HTTP execution path is allowed:

```text
HttpTransport
      ↓
CurlToolAdapter
      ↓
curl subprocess
```

`HttpTransport` is a façade, not a second executor.

Its transport defaults include TLS verification.

### 10.4 Track separation

```text
Track A = local/offline deterministic fixture research
Track B = authorized live canary
```

Track A must not be used to justify claims about external live authorization.

Track B must remain gated by explicit authorization, scope/RoE, and capability enforcement.

---

## 11. Architecture Decisions

### Decision AD-01 — Axiom is a security research capability platform

**Decision**

Axiom is not a generic autonomous browser or attack framework. It is a controlled research/evidence platform for Pi Agent.

**Why**

The project must keep reasoning, controlled physical execution, and human final authority separated.

**Alternatives rejected**

- Letting the LLM directly decide technical truth.
- Letting reporting output become a second source of truth.
- Building a second independent network executor.

**Evidence**

Existing architecture, tests, gate chain, and transport design.

**Do not revert unless**

New production-source evidence changes the responsibility boundary.

---

### Decision AD-02 — Single physical network path

**Decision**

All network requests must terminate through the canonical transport path.

**Why**

Multiple network paths make capability enforcement, RoE enforcement, evidence capture, and provenance incomplete.

**Alternatives rejected**

Direct `requests`, raw sockets, browser network calls, arbitrary subprocess network tools, parallel bypass executors.

**Evidence**

`python/packages/core/src/axiom/tools/transport.py` and `curl_adapter.py` architecture.

**Do not revert unless**

A formally reviewed architecture decision establishes a replacement that preserves exactly one authoritative physical execution path.

---

### Decision AD-03 — Research projections are not technical truth

**Decision**

ResearchGraph, Finding, Report, UI projections, and Knowledge Cards are projections from the evidence/Oracle chain.

**Why**

A projection must never become an independent source of truth that can disagree with physical evidence.

**Alternatives rejected**

- Confirming findings solely from model output.
- Treating report generation as a promotion mechanism.

**Evidence**

Truth lineage and PromotionGate architecture.

**Do not revert unless**

A new source-of-truth contract is formally established and all dependent gates are redesigned coherently.

---

### Decision AD-04 — CONFIRMED has one promotion edge

**Decision**

`PromotionGate` is the sole valid transition into `CONFIRMED`.

**Why**

Technical truth needs a deterministic, auditable promotion point.

**Alternatives rejected**

Direct `Finding(status="CONFIRMED")`, report-side confirmation, or model-generated confirmation.

**Evidence**

`python/packages/core/src/axiom/gates/verification.py`.

**Do not revert unless**

A new architecture explicitly preserves a unique audited promotion edge.

---

### Decision AD-05 — Bounty eligibility is separate from technical truth

**Decision**

`BountyEligibilityGate` decides eligibility for submission/reporting semantics; it does not mutate technical truth.

**Why**

Eligibility depends on program rules, while truth depends on evidence and verification.

**Evidence**

`python/packages/core/src/axiom/gates/bounty_eligibility.py`.

**Do not revert unless**

A formal contract merges the concepts without reintroducing epistemic ambiguity.

---

### Decision AD-06 — Live canary is read-only by default

**Decision**

External live canary execution is read-only by default.

**Why**

Live research has real operational impact. Destructive behavior must not be enabled by ordinary configuration.

**Evidence**

ADR 0007 / D6 contract / focused negative tests.

**Do not revert unless**

A new formal live-engagement authorization design is established and independently reviewed.

---

### Decision AD-07 — Standard authorization JSON cannot self-grant destructive permission

**Decision**

The standard `--authorization-record` input cannot authorize destructive methods solely by setting `allow_destructive=true`.

**Why**

The boolean has no independent provenance. Accepting it as authoritative allows self-authorization.

**Correct fix**

Fail closed with the existing `AuthorizationPrerequisiteError` before `ResearchScope` is constructed.

**Wrong fixes rejected**

- silently convert `true` to `false`;
- construct the scope and rely on downstream blocking;
- add an unapproved signature/issuer protocol merely for this patch.

**Evidence**

RED test `test_cli_cannot_self_grant_destructive_authorization` followed by current D6/RoE green regression.

**Do not revert unless**

A formally defined and trusted second-level authorization source is implemented.

---

### Decision AD-08 — aimy is a knowledge/capability supplier, not a second scanner

**Decision**

Aimy may supplement Axiom's research attack knowledge and hypothesis space, but must not create a second physical attack execution architecture.

**Why**

Axiom's strength is deterministic execution/evidence provenance; aimy's useful content is primarily detector/payload/heuristic knowledge.

**Alternatives rejected**

- importing aimy's `requests.Session` execution directly;
- raw socket OOB execution;
- uncontrolled ThreadPoolExecutor network fan-out;
- browser-based network execution;
- weaponization / reverse shell / auto-pwn;
- automatic target or method expansion.

**Evidence**

Aimy archaeology report against `aimy-skill` commit `2f68e36`.

**Do not revert unless**

A new architecture explicitly changes the single-executor invariant.

---

## 12. Data / API / Type Contracts

## 12.1 `CanaryAuthorizationRecord`

[FACT]

Current dataclass contract:

```text
CanaryAuthorizationRecord
    authorization_id: str
    target_domain: str
    authorized_by: str
    authorized_at: str
    valid_until: str
    engagement_type: str = "READ_ONLY_CANARY"
    allow_destructive: bool = False
    notes: str = ""
```

The dataclass is frozen.

### Semantics

```text
authorization_id
    identifier for the engagement authorization record

target_domain
    domain covered by the authorization

authorized_by
    human/authority label supplied by the record
    NOTE: this field alone is not treated as trusted destructive approval provenance

authorized_at
    authorization start/creation timestamp field

valid_until
    authorization expiration timestamp field

engagement_type
    defaults to READ_ONLY_CANARY

allow_destructive
    defaults to false
    STANDARD JSON INPUT MUST NOT BE ABLE TO SELF-GRANT TRUE

notes
    optional human-readable notes
```

### Important limitation

[UNKNOWN]

The current model does not define a separate trusted representation for the required second-level written destructive authorization.

Do not invent such a schema in the next session.

---

## 12.2 `ResearchScope`

[FACT]

Known fields include:

```text
target_domain: str
included_subdomains: List[str]
excluded_paths: List[str]
allowed_methods: List[str]
authorization_boundary: str = "AUTHORIZED_ENGAGEMENT_ONLY"
authorization_record: Optional[CanaryAuthorizationRecord] = None
```

Known semantics:

```text
included_subdomains
    additional allowed subdomains

excluded_paths
    routes that are always excluded

allowed_methods
    explicit method capability set

authorization_boundary
    identifies the live authorization boundary

authorization_record
    optional authorization evidence bound to the scope
```

### Read-only method policy used by targeted audit

Current CLI behavior:

```text
no authorization record / non-destructive authorization
    → ["GET", "POST", "PUT"]
    → DELETE excluded

allow_destructive=true through standard JSON
    → rejected before Scope construction
```

The old implementation that directly mapped an untrusted `allow_destructive=true` to DELETE is no longer valid.

---

## 12.3 `AuthorizationPrerequisiteError`

[FACT]

This is the existing error type used for authorization preconditions.

It is the error selected by the destructive self-grant fix.

### Current rule

```text
untrusted destructive authorization input
    → AuthorizationPrerequisiteError
    → no Scope creation
```

---

## 12.4 CLI contract

[FACT / current implementation]

`python/scripts/run_targeted_audit.py` accepts an authorization record file through:

```text
--authorization-record <PATH>
```

The loader requires a JSON object containing at least:

```text
authorization_id
target_domain
authorized_by
authorized_at
valid_until
```

Optional/defaulted values include:

```text
engagement_type = "READ_ONLY_CANARY"
allow_destructive = false
notes = ""
```

Invalid/missing file, invalid JSON, non-object JSON, or missing required fields are treated as loader errors rather than silently accepted.

### Loader provenance

[FACT]

The project currently has `load_authorization_record` in:

```text
python/packages/core/src/axiom/brain/scope.py
```

The current worktree has `run_targeted_audit.py` importing that loader rather than keeping a duplicate local implementation.

This loader relocation is a current uncommitted worktree change and is not the same thing as the destructive fail-closed fix, which is already in HEAD.

---

## 12.5 ResearchTask cross-language contract

[FACT]

Axiom has a strict cross-language `ResearchTask` contract used by the Python/Rust boundary.

The architecture requires:

```text
strict field validation
no silent fallback
explicit serialization contract
crash/retry taxonomy
duplicate prevention
```

The exact complete seven-field schema should be re-read from:

```text
python/packages/core/src/axiom/recon/research_adapter.py
```

before any cross-language changes.

Do not reconstruct it from memory.

---

## 12.6 Evidence contract

[DECISION]

Technical truth is tied to canonical evidence including immutable/referenceable observation data and content hashes.

A `ResearchGraph` node is projection state and should reference evidence rather than manufacture facts.

---

## 12.7 Finding / verification contract

[DECISION]

Expected truth progression:

```text
Candidate
    ↓
Fresh Verification
    ↓
Independent Verification
    ↓
PromotionGate
    ↓
CONFIRMED
```

Any code path that jumps directly to `CONFIRMED` must be treated as an architecture violation.

---

## 13. Algorithms / Workflow

## 13.1 Current D6 authorization workflow

```text
Input:
    authorization JSON path
        +
    target CLI arguments
        ↓
Load:
    parse JSON
    validate required authorization fields
        ↓
Decision:
    if live external scope lacks authorization
        → AuthorizationPrerequisiteError

    if authorization record has allow_destructive=true
        → AuthorizationPrerequisiteError

    otherwise
        → continue to scope creation
        ↓
Scope:
    ResearchScope(... authorization_record=auth_record)
        ↓
Allowed methods:
    read-only set unless an independently trusted destructive capability exists
        ↓
RoE:
    Host Scope
      → Method / Destructive
      → Excluded Path
      → Live Authorization
        ↓
Execution:
    only after all gates pass
```

## 13.2 Full research workflow

```text
Intent
  ↓
Skill match
  ↓
Capability decision
  ↓
Scope / RoE
  ↓
Typed ToolRequest
  ↓
Gateway
  ↓
HttpTransport
  ↓
CurlToolAdapter
  ↓
Physical bytes
  ↓
Canonical Evidence
  ↓
Truth Oracle
  ↓
Candidate / Finding
  ↓
Fresh verification
  ↓
Independent verification
  ↓
PromotionGate
  ↓
CONFIRMED
  ↓
Bounty eligibility
  ↓
Submission package
  ↓
Human approval
  ↓
Manual submission
```

## 13.3 Stop conditions

The system must stop for:

```text
missing live authorization
out-of-scope host
disallowed method
excluded path
blocked destructive capability
capability violation
transport failure
rate-limit condition
budget exhaustion
verification failure
independent verification failure
promotion failure
human approval not granted
```

## 13.4 Failure semantics

[DECISION]

Do not reinterpret operational failures as security findings.

Examples:

```text
429 rate limit
    ≠ vulnerability
transport failure
    ≠ defensive success
blocked request
    ≠ confirmed authorization bypass
```

The research loop contains explicit deterministic classifications for transport/rate-limit conditions.

---

## 14. Verified Tests

| Test | Purpose | Behavior protected | Command | Result |
|---|---|---|---|---|
| D6 authorization export contract | Required auth types/errors exist | Contract availability | `uv run --group dev pytest -q tests/test_d6_live_canary_negative_contract.py` | PASS |
| D6 default destructive blocking | DELETE blocked by default | Read-only live safety | Same D6 command | PASS |
| D6 out-of-scope target | Foreign/forged host blocked | Scope boundary | Same D6 command | PASS |
| D6 excluded path | Logout/restart-like excluded routes blocked | RoE blacklist | Same D6 command | PASS |
| D6 valid read-only authorization | Authorized read-only path passes RoE | Valid canary slice | Same D6 command | PASS |
| D6 authorization mismatch | Wrong auth domain blocked | Authorization binding | Same D6 command | PASS |
| D6 missing authorization | External live target without auth fails closed | No-auth live path | Same D6 command | PASS |
| D6 CLI authorization record input | CLI must bind external auth input | Explicit authorization ingestion | Same D6 command | PASS |
| D6 read-only DELETE exclusion | Standard CLI scope excludes DELETE | Method capability boundary | Same D6 command | PASS |
| D6 self-grant negative contract | `allow_destructive=true` cannot self-authorize | Anti-self-grant | Same D6 command | PASS |
| D6 config-example contract | Example authorization config matches loader contract | Golden config shape | Same D6 command | PASS |
| RoE regression | Preserve error precedence and enforcement | Gate ordering | `uv run --group dev pytest -q tests/test_d6_live_canary_negative_contract.py tests/test_roe_enforcement_gate_contract.py` | 17 passed |
| Historical monorepo baseline | Broad regression anchor | Recovery baseline | historical user-returned run | Python 248 / Rust 15 / Ruff 0 |
| Historical Node smoke | Node workspace sanity | Toolchain anchor | historical user-returned run | PASS |

### 14.1 Failure-to-fix registry for current D6

#### Failure: missing live authorization was bypassed

```text
Symptom:
external target + authorization_record=None did not raise

Root Cause:
authorization check was conditional on authorization_record existing

Wrong Approach:
trust optional authorization object if present

Correct Fix:
external live execution with missing authorization fails closed

Regression:
D6 missing-authorization negative test
```

#### Failure: auth error masked more specific RoE errors

```text
Symptom:
destructive/out-of-scope/excluded-path tests failed after adding auth check

Root Cause:
live authorization check ran too early

Wrong Approach:
place authorization failure before specialized boundary errors

Correct Fix:
preserve:
Host Scope → Method/Destructive → Excluded Path → Live Authorization

Regression:
focused D6 suite returned 7/7, then later 13/13
```

#### Failure: self-authored destructive permission

```text
Symptom:
standard JSON with allow_destructive=true enabled DELETE

Root Cause:
untrusted boolean was treated as authoritative destructive approval

Wrong Approach:
directly map boolean to allowed_methods

Correct Fix:
raise AuthorizationPrerequisiteError before Scope construction

Regression:
test_cli_cannot_self_grant_destructive_authorization
```

---

## 15. Failure / Pitfall Registry

### Pitfall 1 — Treating HEAD and worktree as the same state

**Problem**

HEAD may be correct while the worktree contains uncommitted experiments, migrations, or docs.

**Symptom**

A handoff claims a clean version while `git status` shows substantial uncommitted changes.

**Root Cause**

Provenance was described from conversation memory rather than fresh Git evidence.

**Correct Fix**

Always distinguish:

```text
HEAD
origin/main
worktree
untracked
```

**Prevention**

Every state snapshot must include exact Git evidence.

---

### Pitfall 2 — Claiming the fail-closed fix is an uncommitted change

**Problem**

The destructive fail-closed fix was previously described as a worktree modification.

**Root Cause**

The latest Git audit shows it is already committed in HEAD `01a4d36`.

**Correct State**

```text
fail-closed = in HEAD
loader relocation = uncommitted worktree
```

**Prevention**

Use `git show HEAD:<path>` plus `git diff` before assigning provenance.

---

### Pitfall 3 — Silently degrading destructive authorization to read-only

**Problem**

Changing `true` to `false` would hide an attempted unsafe authorization.

**Correct rule**

Reject explicitly.

**Prevention**

Fail closed with an existing authorization-prerequisite error.

---

### Pitfall 4 — Inventing a second approval protocol

**Problem**

Adding `approval_id`, signatures, issuer roles, or second-factor fields without an architecture decision would create an unapproved protocol.

**Correct rule**

Record the requirement as [UNKNOWN] until a formal source defines the trusted representation.

---

### Pitfall 5 — Assuming green focused tests imply full release readiness

**Problem**

Focused D6/RoE green does not prove the entire repository is release-ready.

**Correct interpretation**

Current focused safety contract is green; broader post-change release acceptance remains unverified.

---

## 16. Do Not Repeat

- Do not infer function bodies from compressed/AST skeletons; use the project's source inspection tooling when source is incomplete.
- Do not assume a CLI flag or JSON bool is an independently trusted authorization source.
- Do not add a special case for one named target when the contract is general.
- Do not create a second physical network executor.
- Do not let report/projection layers become technical truth.
- Do not bypass `PromotionGate` to create `CONFIRMED`.
- Do not equate rate limiting or transport errors with vulnerability verdicts.
- Do not run live external requests without the required authorization and capability boundary.
- Do not merge aimy execution primitives directly into Axiom's transport layer.
- Do not use `python -c` for repository work; use `uv` and project scripts.
- Do not use global/system Python packages; use the project uv workspace.
- Do not make multiple unrelated code changes in one unverified action.
- Do not update the handoff with claims that are not supported by current source/test/Git evidence.
- Do not rewrite or delete existing contract tests to make a change pass.

---

## 17. Invariants

These are engineering invariants that must survive future work.

### 17.1 Security invariants

```text
No authorization
    → no external live execution

Out of scope
    → no physical request

Excluded path
    → blocked

Disallowed method
    → blocked

Untrusted allow_destructive=true
    → rejected before Scope construction

Destructive authorization
    → requires independently authorized source not yet modeled in current standard JSON

CONFIRMED
    → only via PromotionGate
```

### 17.2 Execution invariants

```text
One physical network path
    HttpTransport → CurlToolAdapter → curl

No parallel bypass path
No browser bypass path
No raw socket bypass path
```

### 17.3 Truth invariants

```text
LLM proposal ≠ technical fact
Finding projection ≠ source of truth
Report ≠ promotion mechanism
Graph projection ≠ evidence authority
Bounty eligibility ≠ technical truth
```

### 17.4 Verification invariants

```text
Candidate
→ Fresh Verification
→ Independent Verification
→ PromotionGate
→ CONFIRMED
```

### 17.5 Repository invariants

```text
Production code stays in production directories
Contract tests stay in test directories
Temporary experiments stay in tmp/
Generated reports stay in artifacts/
Durable architecture docs stay in docs/
```

---

## 18. Open Issues

### OI-01 — Repository handoff write / provenance cleanup

**Impact**

A new AI can still encounter an inconsistent repository if `HANDOFF.md` remains stale or mixed with unrelated dirty work.

**Current Evidence**

HEAD already contains the D6 fail-closed fix; worktree contains additional uncommitted documentation and loader changes.

**Known**

The correct state is D6 GREEN, but worktree provenance is mixed.

**Unknown**

Whether every current dirty change is intended to remain.

**Next Verification**

Review final diff and install this handoff into the repository root.

---

### OI-02 — Full monorepo regression after current D6 work

**Impact**

Broad release confidence is incomplete.

**Current Evidence**

Historical broad baseline is green; current focused D6/RoE regression is green.

**Known**

```text
D6 + RoE = 17 passed
Historical Python = 248 passed
Historical Rust = 15 passed
Historical Ruff = 0
```

**Unknown**

Final current full-monorepo result after all present worktree changes.

**Next Verification**

A separately authorized full regression after repository-state stabilization.

---

### OI-03 — Trusted destructive approval representation

**Impact**

Destructive live capability cannot safely be enabled by standard authorization JSON.

**Current Evidence**

`allow_destructive=true` is currently rejected.

**Known**

ADR semantics require independent higher-level human authorization.

**Unknown**

The exact machine-verifiable artifact/protocol for that independent approval.

**Next Verification**

Formal architecture decision and contract design; do not invent fields ad hoc.

---

### OI-04 — Documentation relocation consistency

**Impact**

The latest Git audit reports deletion under `docs/ai/` and untracked replacement docs under `docs/`.

**Known**

This appears to be documentation relocation/history work.

**Unknown**

Exact intended final path set and whether the relocation has been committed.

**Next Verification**

Fresh Git diff review.

---

### OI-05 — Authorization loader contract placement

**Impact**

The loader is currently in `scope.py` in the worktree, but this is not in HEAD.

**Known**

`run_targeted_audit.py` currently imports the loader.

**Unknown**

Whether the final architecture intends the loader to remain in `scope.py` or to have a separate config-boundary module.

**Next Verification**

Use the existing loader contract test and architecture review; avoid duplicating loaders.

---

### OI-06 — Aimy integration

**Impact**

Research coverage could be expanded, but premature integration could violate Axiom's execution architecture.

**Known**

Aimy analysis found reusable static knowledge and detector ideas.

**Unknown**

Exact future adapter API to be approved.

**Next Verification**

Begin with A0 inventory / A1 static knowledge intake only after the current repository handoff/provenance state is stable.

---

## 19. Environment / Toolchain

| Component | Current known value | Level |
|---|---|---|
| OS | Linux Mint 22.3 Cinnamon | [FACT] |
| Rust | Rust 2024 workspace | [FACT] |
| Cargo workspace resolver | 3 | [FACT] |
| Python workspace | uv-based | [FACT] |
| Python execution rule | use `uv run`; no global/system pip | [DECISION] |
| Node workspace | pnpm + NodeNext strict TypeScript | [FACT] |
| React/Tauri | not part of headless mainline | [DECISION] |
| Pi Agent | current orchestration/executor environment | [FACT] |
| Local model | local 38B-class LLM referenced by current collaboration context | [FACT] |
| Exact local model name/version | UNKNOWN | [UNKNOWN] |
| Network credentials | not stored in this document | [DECISION] |
| External live authorization | not embedded here | [DECISION] |
| Environment variables | UNKNOWN unless supplied by executor | [UNKNOWN] |
| Reproducible data snapshot | UNKNOWN | [UNKNOWN] |

### 19.1 Canonical test/tool commands

Python focused:

```bash
uv run --group dev pytest -q \
  tests/test_d6_live_canary_negative_contract.py
```

D6 + RoE:

```bash
uv run --group dev pytest -q \
  tests/test_d6_live_canary_negative_contract.py \
  tests/test_roe_enforcement_gate_contract.py
```

Historical Rust baseline:

```bash
cargo test --workspace
```

Historical Python baseline:

```bash
uv run --project python pytest
```

Use exact project paths and do not substitute global Python.

---

## 20. Roadmap

Roadmap is intentionally separate from `CURRENT OBJECTIVE`.

### Phase A — Repository state / handoff stabilization

[TODO]

```text
CURRENT OBJECTIVE
    ↓
finalize HANDOFF + provenance
    ↓
cleanly identify current code/document state
```

### Phase B — Aimy A0 Inventory

[TODO]

Inventory aimy's source, detectors, data structures, and transport assumptions without copying the execution architecture.

### Phase C — Aimy A1 Knowledge intake

[TODO]

Candidate static knowledge:

```text
payload corpora
WAF signatures
SQLi payload families
JWT families
SSRF signatures
parameter classification patterns
semantic-diff heuristics
```

Target architecture:

```text
Aimy knowledge
    ↓
Axiom Knowledge Layer
    ↓
Typed Operator Registry
    ↓
Research Planner
    ↓
ToolRequest
    ↓
Capability Gate
    ↓
RoE
    ↓
HttpTransport / Curl
    ↓
Evidence / Oracle / Verification
```

### Phase D — Typed research operators

[TODO]

Convert research ideas into typed, bounded operators that output hypotheses or transformations rather than truth.

### Phase E — Fixture validation

[TODO]

Run new aimy-derived capabilities against local deterministic fixtures before any live path.

### Phase F — Authorized live canary

[TODO]

Only after:

```text
authorization
+ capability boundary
+ RoE
+ evidence
+ verification
+ promotion
```

are re-certified.

### Aimy priority guidance

[DERIVED]

Likely high-value reusable areas:

```text
P0:
static payload/WAF knowledge
semantic diff
second-order patterns
dual-principal IDOR reasoning

P1:
SQLi heuristics / DBMS hints
JWT families
parameter classification

P2:
SSRF
race/TOCTOU redesign
attack-graph chaining
browser-dependent XSS verification
```

### Explicitly rejected aimy imports

[DECISION]

Do not port directly:

```text
requests.Session network execution
raw socket OOB listener
ThreadPoolExecutor as Axiom transport
verify_ssl=False defaults
weaponization / reverse shell / auto-pwn
automatic target expansion
automatic method expansion
Playwright network path
length-difference IDOR judgment
direct confidence-score promotion
```

---

## 21. Recovery Protocol

A newly assigned AI must follow this exact sequence.

### Step 1 — Read this handoff

Do not begin coding.

### Step 2 — Read the actual source

At minimum:

```text
python/packages/core/src/axiom/brain/scope.py
python/scripts/run_targeted_audit.py
python/tests/test_d6_live_canary_negative_contract.py
python/tests/test_roe_enforcement_gate_contract.py
python/packages/core/src/axiom/tools/transport.py
python/packages/core/src/axiom/tools/curl_adapter.py
python/packages/core/src/axiom/gates/verification.py
```

### Step 3 — Read the governing documentation

At minimum:

```text
docs/adr/0007-live-canary-boundary.md
docs/ai/AXIOM-ROADMAP.md      # if this path still exists after relocation
docs/ai/AXIOM-ARCHITECTURE-DECISIONS.md  # if this path still exists
```

Use the current actual paths from Git/source evidence.

### Step 4 — Verify Git state

Check:

```text
git rev-parse HEAD
git branch --show-current
git rev-parse origin/main
git status --short
git diff --check
```

Do not assume a previous worktree description is still true.

### Step 5 — Re-run the Last Known Good focused test

```bash
uv run --group dev pytest -q \
  tests/test_d6_live_canary_negative_contract.py \
  tests/test_roe_enforcement_gate_contract.py
```

### Step 6 — Compare source to this handoff

If source/test behavior differs:

```text
do not guess
record the conflict
prefer latest executable evidence
update the handoff only after verification
```

### Step 7 — Restore CURRENT OBJECTIVE

```text
repository handoff / provenance stabilization
```

Do not jump to aimy or live scanning merely because they appear on the roadmap.

### Step 8 — Execute only NEXT SINGLE ACTION

One atomic action per interaction.

---

## 22. AI Collaboration Protocol

### 22.1 Human/AI division of labor

```text
ChatGPT / planning AI
    = planner / architect / researcher / verifier of evidence supplied by executor

Pi Agent / local runtime
    = actual command executor / source editor / test runner
```

This chat environment does not have direct write/Bash access to the user's repository.

Therefore:

```text
Never claim a repository write or command succeeded
unless the executor returns the actual result.
```

### 22.2 Working style

[DECISION]

- Chinese preferred for coordination.
- One atomic logical action per interaction.
- Red → Green → Focused Regression.
- Read source before modifying behavior.
- Return complete stdout/stderr.
- No guessing from filenames or compressed skeletons.
- No broad refactor during focused fixes.
- Preserve evidence provenance.

### 22.3 Default AI output format

A newly assigned AI should respond in this shape:

```text
# 1. 当前目标

# 2. 黄金标准出处溯源

# 3. 原理与解说

# 4. 执行内容

## 反馈要求
```

The execution section should contain only the next logical action.

### 22.4 Python rules

```text
Use:
    uv run ...

Do not use:
    global pip
    system Python
    python -c
```

For non-trivial temporary scripts:

```text
tmp/<descriptive-name>.py
```

### 22.5 Test rules

Do not delete or weaken an existing contract merely to make new code green.

A passing test is retained as behavior evidence.

### 22.6 Source archaeology rule

If source is compressed/AST-only/partial:

```text
use project source inspection tooling
do not infer missing function bodies
```

---

## 23. Security / Sensitive Data Boundary

This handoff must never contain:

```text
real tokens
passwords
private keys
cookies
auth headers
session secrets
unnecessary personal data
unnecessary live target identifiers
```

Use:

```text
redacted
fixture
localhost
mock
environment variable
placeholder
```

### Current authorization handling

A live authorization record should be supplied to the executor as a controlled artifact.

The handoff documents only the schema shape and behavior.

It does not embed a real authorization document.

### Destructive authorization

The current safety rule is:

```text
standard authorization JSON
    ≠
independently trusted destructive approval
```

Therefore:

```text
allow_destructive=true
    → reject
```

until a separately defined trusted authorization source exists.

---

## 24. Reproducibility Status

# CONDITIONALLY REPRODUCIBLE

### Why not FULLY REPRODUCIBLE

[FACT]

The current state is reproducible for the focused safety contract:

```text
D6 + RoE = 17 passed
```

and the destructive fail-closed code is identified in HEAD `01a4d36`.

However:

- the worktree is dirty;
- documentation relocation/deletion work is mixed into the tree;
- the authorization loader has uncommitted changes;
- the latest full monorepo regression after all present changes has not been re-certified;
- the exact final state of relocated docs is not fully enumerated in the latest audit;
- external live authorization is intentionally not embedded.

### What is reproducible now

```text
D6 authorization negative contract
D6 read-only canary behavior
RoE enforcement
destructive self-grant rejection
HEAD provenance relationship
```

### What is not yet certified

```text
final clean worktree
full monorepo post-change regression
trusted destructive approval protocol
live production execution
completed aimy integration
```

---

## 25. Handoff Self-Check

The following checklist must be answerable by a new AI.

```text
[x] 一个新 AI 是否知道当前到底在做什么？
    YES — D6/RoE safety is GREEN; current work is repository handoff/provenance stabilization.

[x] 一个新 AI 是否知道最后一次成功状态？
    YES — D6 13 passed; D6 + RoE 17 passed.

[x] 一个新 AI 是否知道最后修改了哪些文件？
    YES — tracked/untracked worktree changes are listed, with provenance caveats.

[x] 一个新 AI 是否知道为什么这么设计？
    YES — architecture decisions and anti-self-grant rationale are recorded.

[x] 一个新 AI 是否知道哪些行为不能破坏？
    YES — invariants cover authorization, transport, truth, verification, and repository boundaries.

[x] 一个新 AI 是否知道当前唯一下一步？
    YES — reconcile/install final HANDOFF against the dirty worktree.

[x] 一个新 AI 是否知道当前阶段不能做什么？
    YES — Out of Scope explicitly prohibits aimy integration/live scan/transport refactor/etc.

[x] 一个新 AI 是否知道如何运行测试？
    YES — canonical uv/Cargo commands are recorded.

[x] 一个新 AI 是否知道哪些信息尚未确定？
    YES — explicit [UNKNOWN] sections exist.

[x] 一个新 AI 是否能够在源码缺失部分情况下依据文档继续恢复？
    YES — the durable architecture, state machine, contracts, test anchors, and recovery protocol are recorded.
```

### Final state capsule

```text
PROJECT:
    Axiom

CURRENT BRANCH:
    main

CURRENT HEAD:
    01a4d361b6c390936a17d14c14085c946b7da544

ORIGIN/MAIN:
    488ac16e4960807de62773187a30030dd4f49986

WORKTREE:
    DIRTY

D6:
    GREEN

D6 TEST:
    13 passed / 0 failed

D6 + RoE:
    17 passed / 0 failed

DESTRUCTIVE SELF-GRANT:
    BLOCKED

DELETE-ENABLED SCOPE FROM STANDARD JSON:
    NOT CREATED

CURRENT OBJECTIVE:
    HANDOFF / provenance stabilization

NEXT SINGLE ACTION:
    reconcile final HANDOFF with current dirty worktree

AIMY:
    RESEARCHED, NOT INTEGRATED

LIVE EXTERNAL SCANNING:
    NOT CURRENTLY AUTHORIZED BY THIS HANDOFF

REPRODUCIBILITY:
    CONDITIONALLY REPRODUCIBLE
```

---

## Authority and precedence reminder

When a future AI sees conflicting information:

```text
1. Direct production source and current test output
2. Frozen architecture / ADR
3. Certified phase evidence
4. Roadmap
5. HANDOFF
6. Model interpretation
```

Conflict handling:

```text
HANDOFF vs source
    → prefer source

HANDOFF vs latest test
    → inspect latest test and source

Current source vs old roadmap
    → prefer current source, record divergence

Unknown information
    → mark UNKNOWN

Do not guess
Do not silently reconcile
Do not rewrite history
```

**This document is a state snapshot, not permission to broaden scope.**

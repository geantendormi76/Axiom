# Axiom Implementation Roadmap

> **Document Status**: `AUTHORITATIVE / UNLOCKED`
> **Architecture Status**: `D1–D7 FROZEN`
> **Phase 0 Status**: `CLOSED / P0 CONFORMANCE GATE PASSED`
> **Roadmap Mode**: `IMPLEMENTATION ROADMAP`
> **Primary Runtime Model**: `Pi Agent → Axiom Capability Platform`
> **Native Product Shape**: `Headless CLI / Process-Oriented Core`
> **Live Target Mode**: `Explicitly Authorized Only`
> **Fixture Track**: `Deterministic / Offline / No Public Internet`
> **Current Certified Regression Baseline**: `214 passed / 0 failed / 0 warnings`
> **Known Non-Blocking Conformance Item**: `D2 allowed-tools Capability Enforcement (P1)`

---

# 0. Document Authority, Purpose, and Precedence

## 0.1 Purpose
This document is the authoritative implementation roadmap for Axiom after completion of:
```text
D1–D7 Architecture Freeze
        ↓
Phase 0 P0 Conformance Closure
        ↓
Architecture Compliance Gate
        ↓
Roadmap Generation
```
The purpose of this document is to translate the frozen architecture into an ordered implementation program that is architecture-first, gate-first, negative-test-first, owner-explicit, evidence-lineage preserving, fixture/live separated, phase-locked, independently verifiable, and resistant to architecture drift.
This roadmap derives work strictly from `docs/ai/AXIOM-ARCHITECTURE-DECISIONS.md`.

## 0.2 Authority Precedence
```text
1. Directly verifiable production source and test evidence
2. Frozen Architecture Decisions / ADR Register
3. Certified Phase Exit Evidence
4. This Roadmap
5. HANDOFF operational snapshot
6. Model interpretation / prose
```

## 0.3 Implementation Philosophy
Axiom follows: `Architecture → Contract → Negative Contract → Implementation → Focused Verification → Integration/E2E → Regression → Phase Exit Gate → Next Phase`.
The project does NOT accept:
- `Code Exists ≠ Architecture Proven`
- `Tests Green ≠ Architecture Compliant`
- `Feature Complete ≠ Phase Complete`

---

# 1. Global Phase Dependency Graph

```text
Phase 0: P0 Conformance Closure [CLOSED ✅]
    │
    ▼
Phase 1: D2 Capability Enforcement & Pi ↔ Skill/Tool Contract Closure
    │
    ▼
Phase 2: D3 Research Engine / Core Boundary Deep Hardening
    │
    ▼
Phase 3: D4 Cross-Language IPC Hardening & Supervisor Fault Tolerance
    │
    ▼
Phase 4: Track A Offline Single-Endpoint Vertical MVP
    │
    ▼
Phase 5: Authoritative Delivery Projection & Legal-Format Output (SARIF, OpenVEX)
    │
    ▼
Phase 6: Track B Authorized Live Canary (ikuai8.com Single Slice)
    │
    ▼
Phase 7: Production Hardening, Recovery, Rate Control, & Release Acceptance
```

---

# 2. Phase Summaries & Exit Gates

### Phase 0: P0 Conformance Closure [CLOSED ✅]
- **Target**: Eliminate D5 second physical path and D6 premature confirmation.
- **Result**: `download.py` routes through `HttpTransport`; `PromotionGate.promote()` establishes Single Promotion Edge; G0.1 AST scan proves 0 second network exits and 1 CONFIRMED owner; 214 tests pass.

### Phase 1: D2 Capability Enforcement [CURRENT 🟢]
- **Objective**: Convert Skill `allowed-tools` from parsed metadata into an enforced capability permission.
- **Scope**: `axiom.skills.contracts`, `axiom.skills.registry`, `axiom.tools.contracts`, `axiom.tools.transport`.
- **Negative Tests**: Skill calls undeclared Tool -> FAIL; Pi invokes Tool without Skill capability -> FAIL; Tool invoked without policy/scope -> FAIL.
- **Exit Gate**: Enforced capability boundary proven; negative bypass tests PASS; fixture E2E PASS; full regression PASS.

### Phase 2: D3 Research Engine / Core Boundary Deep Hardening
- **Objective**: Deepen D3 invariants: ResearchGraph is projection-only; information-gain queue prevents dead loops; deterministic budget/turn bounds.
- **Scope**: `axiom.brain`, `axiom.planner`, `axiom.graph`, `axiom.oracle`.
- **Exit Gate**: Graph projection purity proven; dead loop prevention proven; budget bounds enforced; full regression PASS.

### Phase 3: D4 Cross-Language IPC Hardening
- **Objective**: Harden Rust ↔ Python POSIX Stdio IPC; freeze 7-field `ResearchTask` schema; crash recovery and supervisor timeout taxonomy.
- **Scope**: `crates/core`, `axiom/recon/*worker.py`, `axiom/recon/research_adapter.py`.
- **Exit Gate**: IPC schema versioning; crash recovery verified; duplicate prevention proven; Rust + Python cross-language E2E PASS.

### Phase 4: Track A Offline Single-Endpoint Vertical MVP
- **Objective**: First integrated end-to-end vertical slice on `LocalFixtureServer` proving the unbroken causal lineage without public internet.
- **Scope**: Full system execution on 1 deterministic fixture endpoint.
- **Exit Gate**: Complete causal chain proven: Pi Intent ➔ Skill ➔ ToolRequest ➔ Gateway ➔ Raw Bytes ➔ EvidenceRecord ➔ Oracle ➔ Candidate ➔ FreshVerifier ➔ IndependentVerifier ➔ PromotionGate.promote() ➔ CONFIRMED ➔ BountyEligibility ➔ Report Projection.

### Phase 5: Authoritative Delivery Projection
- **Objective**: Formalize reporting as strictly read-only projection (SARIF 2.1.0, OpenVEX, BOUNTY-SUBMISSION.md, findings.json).
- **Scope**: `axiom.reporting`.
- **Exit Gate**: Projection purity proven (zero network, zero state mutation); SARIF/OpenVEX schema compliance PASS.

### Phase 6: Track B Authorized Live Canary
- **Objective**: Validate the architecture against an explicitly authorized live target (ikuai8.com) using the "Seven-One" single vertical canary slice.
- **Scope**: Track B live network execution, strict read-only priority, human final sign-off.
- **Exit Gate**: Explicit authorization record; zero out-of-scope requests; fresh verification reproduced on live wire; human review record certified.

### Phase 7: Production Hardening & Release Acceptance
- **Objective**: System survivability against crashes, timeouts, rate limits, and partial writes.
- **Scope**: Checkpoint recovery, failure injection, rate control, observability.
- **Exit Gate**: Checkpoint integrity PASS; failure injection PASS; production readiness certified.

---

# 3. Canonical Project State Machine

```text
ARCHITECTURE_FROZEN
        ↓
PHASE_0_CLOSED
        ↓
ROADMAP_APPROVED
        ↓
PHASE_1_CAPABILITY_ENFORCEMENT (CURRENT)
        ↓
PHASE_2_RESEARCH_BOUNDARY
        ↓
PHASE_3_IPC_HARDENING
        ↓
PHASE_4_TRACK_A_VERTICAL
        ↓
PHASE_5_DELIVERY_PROJECTION
        ↓
PHASE_6_TRACK_B_LIVE_CANARY
        ↓
PHASE_7_PRODUCTION_HARDENING
        ↓
OPERABLE_MVP
```

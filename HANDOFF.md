# AI Development Handoff Specification

> 本文件不是会议纪要、README 或普通总结。
> 它是 Axiom 当前工程状态的**跨 AI 会话恢复快照**。
>
> **证据原则：** 本文件中的 `[FACT]` 主要来自本会话中用户实际回传的源码审计、测试结果、文件 SHA、命令输出和已有工程记录；由于当前会话环境无法直接读取 `/home/zhz/Axiom`，凡未能在本会话中直接核验的当前工作树/源码状态均明确标为 `[UNKNOWN]`，不得由后续 AI 猜测补齐。

---

## 0. Handoff Metadata

| Field | Value |
|---|---|
| Document | `HANDOFF.md` |
| Purpose | 跨会话恢复当前 Axiom / Aimy migration engineering state |
| Generated | 2026-10-08（具体写入时刻未独立取得仓库时间戳） |
| Repository | `/home/zhz/Axiom` |
| Current branch | `[UNKNOWN]`（本会话无直接 git 访问） |
| Current HEAD | `[UNKNOWN]` |
| Pinned Aimy commit | `[FACT] 2f68e36ce6ee7860876dd034574f5dbefcb8c8d0` |
| Aimy tree | `[FACT] 856f7d209639f58a018009df6f03fe9b75f89b78` |
| Aimy version | `[FACT] 3.7.5` |
| Current phase | `[FACT] A4 — Aimy → Axiom core capability migration` |
| Current migration mode | `[DECISION] 批量推进；不再逐 candidate 做 full-suite` |

---

## 1. Project Identity

### 1.1 System

[FACT] 项目为 Axiom，目标是构建受授权安全研究 / 漏洞发现与 bounty submission 的工程平台。

[FACT] 当前商业/业务方向是面向**正式授权的 Bug Bounty 目标**开展 vulnerability discovery，并保留人工最终 review/submission。

[DECISION] Aimy 不作为 Axiom 的第二扫描器/第二执行器；Aimy 的高价值知识、Skills、prompts、payload corpora、research heuristics、算法可以迁移，但 Aimy 的物理执行架构不迁移。

### 1.2 Aimy baseline

[FACT]
- Repository: `https://github.com/Prohao42/aimy-skill.git`
- Pinned commit: `2f68e36ce6ee7860876dd034574f5dbefcb8c8d0`
- Tree SHA: `856f7d209639f58a018009df6f03fe9b75f89b78`
- Version: `3.7.5`
- License: MIT
- Tracked blobs: `454`
- Source/research files: `343`
- Test files: `63`

[FACT]
- `docs/ai/AIMY-SOURCE-MANIFEST.jsonl`
- SHA256: `ad540de6195091055b423e2b085181400194f0bc0e4a029b7484e65592dad504`

[FACT]
- `docs/ai/AIMY-CAPABILITY-INVENTORY.jsonl`
- SHA256: `9ce42a565064954ba2943da6c2bcfcf4a21f9ecb2012f6fe79e86db2b4cdcbe5`

[FACT]
- `docs/ai/AIMY-MIGRATION-MAP.jsonl`
- SHA256: `60155af543b77663a90a90463705fb5dc0a740cfaa83c7f4c13e46bb6031dd03`
- Records: `148`
- Initial A2 states: `41 SELECTED`, `47 SELECTED_WITH_ADAPTATION`, `20 REVIEW_REQUIRED`, `40 REJECT_DIRECT_PORT`

[FACT]
- Current known provenance artifact was last reported at SHA256:
  `892e3b146407f7e53ecdbc212fe030ecfa89da88046d48e8cfe73f931eef85e5`
- Exact final provenance contents after later migrations: `[UNKNOWN]`; no later provenance modification was reported.

---

## 2. Current Mission

[DECISION]

Axiom 当前工程主任务：

> 在不破坏 Axiom canonical authorization/execution/evidence/truth architecture 的前提下，高保真迁移 Aimy 中高价值、可复用的 research capability。

当前重点是 A4 剩余 P0/P1 核心 capability 的**吞吐式迁移**，而不是重复做外围审计。

---

## 3. Current Objective

[FACT + DERIVED]

当前唯一主推进点：

**继续完成 A4 剩余 P0/P1 中能够收敛到现有 Axiom canonical execution/verification boundary 的核心 detector/reasoning capability。**

当前已证明 detector migration pattern 可复用：
- injected canonical HTTP transport
- `None` transport 时 fail-closed
- deterministic frozen payload catalog
- no second transport
- no detector self-promotion
- focused RED → GREEN

[DECISION]

后续采用**批量迁移**：一轮选择若干同类 P0/P1 candidate，统一迁移；每个 candidate 只跑定向 migration/parity/boundary tests；batch 完成后再决定是否做一次 broader regression。

---

## 4. Next Single Action

**当前唯一下一动作：**

[TODO]

从当前 `AIMY-MIGRATION-MAP.jsonl` / closure ledger 中选择**下一批剩余最高价值的 3–4 个 P0/P1、纯 detector / 可复用 reasoning candidate**，直接按已经验证的 canonical migration pattern 执行 RED → GREEN。

选择时排除：
- 已完成 capability
- `REJECT_DIRECT_PORT`
- 当前仍需独立 architecture adjudication 的 `DEFER_REVIEW`
- browser/OOB/weaponization/second-transport execution capability

**不要先为每个 candidate 重复做 full-suite 或冗长 architecture ceremony。**

---

## 5. Current Scope

### 5.1 In scope

[FACT / DECISION]

- A4 Aimy → Axiom core capability migration
- Python research / detector / Oracle / brain layer
- P0/P1 high-value detector logic
- deterministic payload/knowledge catalog
- canonical `HttpTransport`
- existing Hypothesis / EvidenceSufficiency / InformationGainPlanner / verification / PromotionGate contracts
- targeted tests
- batch migration reports under `tmp/`

### 5.2 Current architectural files of interest

[FACT]
- `python/packages/core/src/axiom/oracle/detectors/`
- `python/packages/core/src/axiom/brain/`
- `python/packages/core/src/axiom/planner/`
- `python/packages/core/src/axiom/gates/`
- `python/tests/`
- `docs/ai/`
- `tmp/`

### 5.3 Out of Scope

[DECISION]

当前阶段不要主动触碰：

- 新 OOB infrastructure
- second network transport
- browser executor / Playwright network path
- weaponization / auto-pwn / reverse-shell capability
- automatic target/method expansion
- second evidence store
- second promotion state machine
- unrelated UI / IPC / performance refactor
- A5
- 与当前 A4 migration 无关的技术债

---

## 6. Last Known Good State

### 6.1 Last known full-suite green state

[FACT]

最近一次已明确回传的**全量测试**是在 NEXT-15：

```text
uv run pytest -q
515 passed, 17 xfailed, 5 xpassed, 0 failed
exit 0
```

此后 NEXT-16/NEXT-17 没有跑 full suite；因此：

[UNKNOWN]
**XSS NEXT-17 之后的 full-suite 当前最终结果未重新验证。**

### 6.2 Most recent focused green state

[FACT]

NEXT-17 XSS：
```text
test_aimy_a4_02_parity.py
test_aimy_a4_02_execution_boundary.py
27 passed / 0 failed
```

[FACT]
XSS migration：
- migrated to canonical transport
- `requests.Session()` fallback removed
- browser verification excluded
- dead imports removed

### 6.3 Last known important behavior

[FACT]
已验证：
- detector HTTP egress 可统一收敛到 `HttpTransport → ToolRequest/HttpSendSpec → CurlToolAdapter`
- detector 缺 transport 时可以 fail-closed
- detector 不负责 `CONFIRMED`
- PromotionGate 是唯一已验证的 `CONFIRMED` transition owner
- Technical Truth 与 Bounty Eligibility 分离
- Independent Verification 存在且有 self-verification hard reject
- Axiom 当前没有 canonical OOB callback/interaction subsystem

### 6.4 Worktree

[UNKNOWN]

当前 git branch、HEAD、最终 `git status --short`、所有新增/修改/删除文件的最终 tracked/untracked 分类，本会话未直接读取仓库验证。

本会话中已知存在**历史 pre-existing untracked files**；后续 AI 不得仅凭 `??` 就认定它们由最近某一步创建。

---

## 7. Completed Work

> Status 使用：`DONE / PARTIAL / BLOCKED / UNVERIFIED / DEPRECATED`

| Item | Status | Evidence | Files | Notes |
|---|---|---|---|---|
| A0 Aimy source audit | DONE | pinned commit/tree/manifest/inventory 已核验 | `docs/ai/AIMY-*` | baseline frozen |
| A2 migration map | DONE | 148 records, SHA verified | `docs/ai/AIMY-MIGRATION-MAP.jsonl` | source of candidate classification |
| Skills / prompt migration | DONE | 24 Skills + existing skills migrated, discovery confirmed | `.agents/skills/` | 24 new skills + 2 existing |
| Knowledge migration | DONE | knowledge graph + payload seeds byte-exact | `axiom/oracle/knowledge_graph.py`, payload YAMLs | 31 A3 records total |
| CVSS | DONE | parity/regression GREEN | `axiom/findings/cvss.py` | migrated from Aimy |
| Payload mutator | DONE | parity/regression GREEN | `axiom/oracle/payloads/payload_mutator.py` | migrated |
| Semantic diff | DONE | import-adapted parity GREEN | `axiom/oracle/semantic_diff.py` | logging adaptation only |
| SQLi detector | DONE | A4-02 boundary + parity GREEN | `axiom/oracle/detectors/sql_injection.py` | requests/threadpool removed from detector boundary |
| XSS detector | DONE | NEXT-17 27/27 focused tests GREEN | `axiom/oracle/detectors/xss_detector.py` | browser execution excluded |
| JWT detector | DONE | 10-fixture strict parity; 21 focused; full regression GREEN at migration time | `axiom/oracle/detectors/jwt_detector.py` | contracted adaptation |
| Auth replay | DONE | parity/regression GREEN | `axiom/oracle/auth_replay.py` | non-executing research signals |
| CMDi non-OOB core | DONE | NEXT-3 37 GREEN; static 12/12 absent | `axiom/oracle/detectors/cmdi_detector.py`, `_cmdi_payloads.py` | OOB/self-promotion excluded |
| Reasoning engine | DONE | NEXT-8 18 GREEN; full suite then 467 passed | `axiom/brain/reasoning.py` | canonical Hypothesis/Planner reuse |
| SQLi OOB non-OOB core | DONE | NEXT-14 37 GREEN; OOB excluded | `axiom/oracle/detectors/sqli_oob.py`, `_oob_payloads.py` | OOB listener deferred |
| SQLi payload parity repair | DONE | A4-02 parity 18/18 | `_sqli_payloads.py` | byte-level drift corrected |
| Test baseline cleanup | DONE | NEXT-15 full suite 0 failed | `python/tests/conftest.py`, selected tests | historical RED is xfail, not swallowed |
| OOB capability adjudication | PARTIAL | canonical OOB absent; deferred | architecture reports | no new OOB infra added |
| A4 closure | PARTIAL | prior closure was OPEN; must rerun after newer migrations | `tmp/AIMY-*CLOSURE*`, migration map/provenance | candidate count needs refreshed audit |

### 7.1 Known candidate-level progress

[FACT from combined verified work history]

Initial closure:
- MIGRATED_VERIFIED = 39
- EXISTING_AXIOM = 3
- total completed basis = 42 / 148

Subsequent completed migration candidates:
- CMDi = +1
- Reasoning = +1
- SQLi-OOB non-OOB core = +1
- XSS = +1

[DERIVED]

Current session-known completed basis:
**46 / 148 ≈ 31.1%**

Remaining candidate count by simple subtraction:
**102 / 148**

However:

[UNKNOWN / IMPORTANT]
这不是一次新的 closure audit；后续 AI 必须以最新 provenance + destination files + migration map 重算最终 ledger，而不是把 `46/148` 永久当作 authoritative ledger。

Initial closure remaining categories were:
- MIGRATE_NEXT = 46
- DEFER_REVIEW = 20
- REJECT_PERMANENT = 40
- EXISTING_AXIOM = 3

其中后续已有 4 个从 migration-next 方向完成，因此可粗略推断剩余 migrate-next 约 42，但这是 `[DERIVED]`，**不是新的审计事实**。

---

## 8. Changed Files

> 本节记录“本会话已知发生过的工程变化”；由于最终 git 状态不可直接读取，不能把下表误当作最终 tracked/untracked 清单。

### 8.1 Added / materialized during migration work

[FACT]
- `python/packages/core/src/axiom/brain/reasoning.py`
- `python/packages/core/src/axiom/oracle/detectors/cmdi_detector.py`
- `python/packages/core/src/axiom/oracle/detectors/_cmdi_payloads.py`
- `python/packages/core/src/axiom/oracle/detectors/sqli_oob.py`
- `python/packages/core/src/axiom/oracle/detectors/_oob_payloads.py`
- `python/tests/test_aimy_a4_next1_cmdi_contract.py`
- `python/tests/test_aimy_a4_next3_cmdi_migration.py`
- `python/tests/test_aimy_a4_next5_reasoning_contract.py`
- `python/tests/test_aimy_a4_next7_reasoning_mapping.py`
- `python/tests/test_aimy_a4_next10_sqli_oob_contract.py`
- `python/tests/test_aimy_a4_next13_sqli_oob_nonoob_core.py`
- `python/tests/test_aimy_a4_next14_sqli_oob_migration.py`
- `tmp/AIMY-A4-*` archaeology/adjudication/migration/baseline artifacts
- 24 Aimy-derived Skills under `.agents/skills/` from A3 migration

[FACT]
Other A3/A4 additions included migrated knowledge/payload data and the logging support required by semantic-diff adaptation.

### 8.2 Modified

[FACT]
- `python/packages/core/src/axiom/oracle/detectors/_sqli_payloads.py`
  - rewritten to match pinned Aimy payload snapshot byte-for-byte
- `python/packages/core/src/axiom/oracle/detectors/xss_detector.py`
  - migrated/adapted to canonical transport
- `python/tests/conftest.py`
  - RED/xfail target classification infrastructure extended
- `axiom` detector export `__init__.py` files
  - CMDi / SQLi-OOB exports added

[FACT]
Earlier A4 migrated/adapted:
- `axiom/findings/cvss.py`
- `axiom/oracle/payloads/payload_mutator.py`
- `axiom/oracle/semantic_diff.py`
- `axiom/oracle/detectors/sql_injection.py`
- `axiom/oracle/detectors/xss_detector.py`
- `axiom/oracle/detectors/jwt_detector.py`
- `axiom/oracle/auth_replay.py`
- knowledge/payload files

[FACT]
`docs/ai/AIMY-MIGRATION-PROVENANCE.jsonl` was updated during earlier migrations.

### 8.3 Deleted / moved

[UNKNOWN]

最终 tracked deleted/moved files未在本会话直接读取。

[FACT]
用户曾报告仓库存在若干 pre-existing `docs/*.md` deletions；这些被明确说明不是当前 migration 工作造成的。具体文件名未在当前 handoff 证据中完整记录。

---

## 9. Current Architecture

### 9.1 Canonical security execution chain

[DECISION / FACT]

```text
Scope / RoE
    ↓
Typed Action
    ↓
Tool Gateway
    ↓
Physical Execution
    ↓
Canonical Evidence
    ↓
Truth Oracle
    ↓
Candidate / Finding
    ↓
Independent Verification
    ↓
PromotionGate
    ↓
BountyEligibilityGate
    ↓
Human Review / Submission
```

### 9.2 Canonical HTTP egress

[FACT]

已验证 detector 的唯一允许 HTTP 路径：

```text
Detector heuristic
    ↓
HttpTransport.request(...)
    ↓
ToolRequest / HttpSendSpec
    ↓
CurlToolAdapter.execute(...)
    ↓
physical execution
    ↓
canonical evidence
```

### 9.3 Aimy role

[DECISION]

Aimy = external research capability / knowledge supplier.

Axiom = authorization + scope/RoE + physical execution + canonical evidence + truth + verification + promotion.

不得恢复成：
`Aimy scanner → independent network execution → Axiom evidence`

### 9.4 OOB boundary

[FACT]

Axiom 当前**没有** canonical OOB callback/interaction subsystem。

Aimy OOB listener：
- `HTTPServer`
- daemon thread
- raw callback mechanism

不能迁移为第二 transport。

[DECISION]
当前 OOB 相关 capability = `DEFERRED`。

---

## 10. Architecture Decisions

### AD-01 — Aimy is capability supplier, not second executor

**Decision**

迁移算法、知识、Skills、payload corpus、heuristics；不迁移 Aimy 的物理执行架构。

**Why**

保持 Axiom single-executor / single-evidence / single-truth chain。

**Alternatives rejected**

直接 port `requests.Session`、raw socket/OOB、browser network、uncontrolled concurrency、auto-pwn。

**Evidence**

A4-02 / A4-03 / A4-04 / NEXT-1 / NEXT-2 等真实边界审计。

**Do not revert unless**

新的源码和架构证据证明 canonical architecture 已发生合法变化。

### AD-02 — One physical network path

**Decision**

Detector 不得自建第二 HTTP transport。

**Why**

所有执行必须服从 Axiom authorization / evidence / verification chain。

**Evidence**

A4-02 canonical transport contract + boundary tests。

### AD-03 — No detector self-promotion

**Decision**

Detector/heuristic 不能把 confidence 直接转为 `CONFIRMED`。

**Why**

Technical Truth 必须由 canonical verification/promotion chain 决定。

**Evidence**

Axiom `PromotionGate` 审计；全仓已验证的 `CONFIRMED` 写入 owner 为 `PromotionGate.promote()`。

### AD-04 — Independent verification must be independent

**Decision**

Detector 自己发现/生成的信号不能被视为独立验证。

**Evidence**

`IndependentVerifier` self-verification hard reject；`FreshSandboxVerifier` 使用隔离 HTTP 重放。

### AD-05 — Technical Truth ≠ Bounty Eligibility

**Decision**

Technical finding promotion 与 bounty eligibility 分开。

**Why**

技术事实判断与项目规则/提交资格是不同语义层。

### AD-06 — OOB capability deferred

**Decision**

Axiom 当前不新造 OOB transport / correlation / evidence / verifier。

**Why**

当前 roadmap 不应因单个 Aimy detector 扩大为新的基础设施域。

**Evidence**

NEXT-2：`CANONICAL_OOB=ABSENT`，decision `DEFERRED`。

### AD-07 — Reasoning uses canonical Hypothesis + Planner

**Decision**

Aimy continuous belief 只能作为 evidence/research signal；最终 hypothesis lifecycle 要服从 canonical Axiom contracts。

**Safety gate**

`best_attack_paths → ExperimentCandidate → InformationGainPlanner.plan()`

**Required gates**

RoE veto + verified/refuted dedup + budget truncation + destructive-risk penalty。

### AD-08 — Migration method is Red → Green → Refactor

[DECISION]

每个 batch 先冻结行为契约，再迁移，最后做定向验证。

但：

[DECISION — current collaboration optimization]

不再对每个 candidate 重复 full-suite。Full-suite 仅在 batch/milestone 做。

---

## 11. Data / API / Type Contracts

> Exact Python signatures are not reproduced unless verified in session output. New AI must inspect source before depending on exact signatures.

### 11.1 `HttpTransport`

[FACT]
Canonical synchronous HTTP transport boundary for migrated detectors.

**Input**
- typed Axiom request/spec (exact signature: `[UNKNOWN]`)

**Output**
- canonical transport response / evidence-compatible observation (exact type: `[UNKNOWN]`)

**Side effect**
- network only through Axiom gateway / CurlToolAdapter

**Must not**
- silently fall back to `requests.Session()`

### 11.2 `_NoOpSession`

[FACT]
Migrated detector pattern for missing transport:
- no real network
- fail-closed
- detector returns non-vulnerable / no execution rather than creating fallback network client.

Exact class signature: `[UNKNOWN]` — inspect existing detector implementation.

### 11.3 `ToolRequest` / `HttpSendSpec`

[FACT]
Typed boundary objects used to express canonical HTTP actions before `CurlToolAdapter.execute()`.

Exact field list and serialization schema: `[UNKNOWN]` for this handoff; source inspection required.

### 11.4 `CurlToolAdapter`

[FACT]
Canonical physical HTTP execution adapter and unique network egress.

### 11.5 `Hypothesis`

[FACT]
Canonical hypothesis model with lifecycle semantics including:
- hypothesis id
- statement
- rationale
- status
- evidence sufficiency / related evidence semantics

Exact current field types: `[UNKNOWN]` until re-read.

### 11.6 `EvidenceSufficiency`

[FACT]
Used to represent evidence sufficiency in the canonical hypothesis lifecycle.

### 11.7 `InformationGainPlanner.plan()`

[FACT]
Execution-candidate selection must apply:
- RoE one-veto
- verified/refuted dedup
- budget truncation
- destructive-risk penalty that cannot be offset by information gain

### 11.8 `IndependentVerifier`

[FACT]
Independent verification component. Self-verification is hard rejected.

### 11.9 `FreshSandboxVerifier`

[FACT]
Fresh HTTP-isolated replay verifier; does not currently provide DNS/UDP OOB callback verification.

### 11.10 `PromotionGate.promote()`

[FACT]
Only verified owner identified for `Verdict.CONFIRMED`.

### 11.11 `BountyEligibilityGate`

[FACT]
Separate downstream eligibility decision from technical truth.

---

## 12. Algorithms / Workflow

### 12.1 Detector workflow

```text
Typed input
→ payload generation / mutation
→ canonical HttpTransport request
→ observation
→ heuristic comparison
→ research signal / candidate
→ Independent Verification
→ PromotionGate
→ technical truth
→ BountyEligibilityGate
```

Detector must stop at research signal/candidate.

### 12.2 Reasoning workflow

[FACT]

```text
Aimy-style belief signal
→ EvidenceSufficiency mapping
→ qualitative invariant evidence
→ canonical Hypothesis resolution
→ planner candidate generation
→ InformationGainPlanner safety gates
→ permitted ExperimentCandidate
```

[FACT]
NEXT-7 contract established:
- belief threshold alone may never produce `VERIFIED`
- sufficiency + qualitative invariant facts are required
- generic `vuln_type → invariant_key` mapping covers the broader taxonomy
- execution candidates go through planner safety gate

[FACT]
NEXT-8 implementation reported:
- belief is evidence signal
- example behavior: `0.50 → PROPOSED`; `0.85 + vulnerable → VERIFIED`; ambiguous → `PROPOSED`
- exact code semantics must be re-verified from current `reasoning.py` before relying on edge cases.

### 12.3 OOB workflow

[FACT]
Current OOB path is deliberately **not implemented in Axiom**.

Any future OOB workflow must not bypass:

```text
authorization
→ canonical evidence/correlation
→ independent verification
→ PromotionGate
```

---

## 13. Verified Tests

### 13.1 Full-suite LKG

[FACT]
Latest explicitly verified full suite before NEXT-17:

```text
uv run pytest -q
515 passed, 17 xfailed, 5 xpassed, 0 failed
exit 0
```

### 13.2 Next migration focused evidence

[FACT]

| Test area | Result |
|---|---|
| CMDi NEXT-3 | 37 GREEN; static 12/12 boundary checks clean |
| Reasoning NEXT-8 | 18 GREEN; then full suite 467 passed |
| SQLi-OOB NEXT-14 | 37 GREEN; OOB excluded |
| XSS NEXT-17 | 27 passed / 0 failed |
| A4-02 SQLi parity after NEXT-12 | 18/18 passed |
| NEXT-15 full suite | 515 passed / 0 failed, 17 xfailed, 5 xpassed |

### 13.3 Meaning of xfail

[DECISION]

`xfail` is used for historical pre-migration archaeology expectations that are intentionally no longer current Axiom regression failures.

Do not restore the old `assert failure → hook changes pytest exit code` anti-pattern.

### 13.4 Current global test status after XSS

[UNKNOWN]

No full suite was run after NEXT-17, so global status after the latest XSS production change is not currently proven.

---

## 14. Failure / Pitfall Registry

### FP-01 — Detector-owned second transport

**Problem**

Aimy detectors used `requests.Session()` / raw socket / custom listener.

**Symptom**

Second execution path, bypassing canonical transport/evidence.

**Root Cause**

Execution logic was embedded in research modules.

**Wrong Approach**

直接原样 port entire detector module.

**Correct Fix**

Inject canonical transport; remove fallback network client.

**Regression Test**

A4-02 boundary tests and detector static audits.

**Future Prevention**

Every migrated detector must prove canonical egress only.

---

### FP-02 — OOB listener is not canonical Axiom OOB

**Problem**

Aimy OOB implementation has its own listener/thread.

**Root Cause**

Axiom currently lacks canonical OOB interaction subsystem.

**Correct Fix**

Defer OOB capability rather than create second transport.

**Regression**

NEXT-2 architecture adjudication and NEXT-10/13 contracts.

---

### FP-03 — Detector self-promotion

**Problem**

Aimy `vote_oob_callback(True)=0.95` / direct `vulnerable=True`.

**Root Cause**

Research heuristic was allowed to carry truth/promotion semantics.

**Correct Fix**

Keep confidence as signal; promotion belongs to Independent Verification + PromotionGate.

---

### FP-04 — Aimy/Axiom SQLi payload byte drift

**Problem**

Case-encoding/comment-injection and TIME_FOR_DBMS catalog drift caused 2 parity failures.

**Root Cause**

Axiom `_sqli_payloads.py` diverged from pinned Aimy payload snapshot.

**Correct Fix**

Rewrite the affected 15 payload collections from the pinned snapshot.

**Regression**

A4-02 parity = 18/18.

---

### FP-05 — EXPECTED_RED polluted full pytest

**Problem**

Historical archaeology RED tests appeared as actual failed tests.

**Wrong Approach**

Use hooks to convert failed pytest reports into successful exit.

**Correct Fix**

Use explicit `pytest.mark.xfail` for historical expected failures while preserving archaeology evidence.

**Regression**

NEXT-15 full suite = 0 failed.

---

### FP-06 — Provenance schema naming ambiguity

**Problem**

A4 closure audit reported `migration_status=null` across provenance records, while earlier migration records were reported with `status=PARITY_GREEN`.

**Current State**

[UNKNOWN]
Exact current schema semantics were not re-read after closure.

**Correct future action**

Perform a read-only schema reconciliation before any provenance rewrite.

---

## 15. Do Not Repeat

[DECISION]

1. 不猜接口、不要凭文件名假设模块语义。
2. 不把 Aimy `requests`, raw socket, browser, OOB listener 当作可直接迁移的执行能力。
3. 不建立第二 transport / second evidence chain / second promotion state machine。
4. 不让 detector 自己产生 `CONFIRMED`。
5. 不把 continuous confidence 直接当 canonical hypothesis status。
6. 不为单个 vuln/type 添加 special-case promotion。
7. 不把 historical archaeology RED 当 current regression。
8. 不用 pytest hook 吞掉真实失败。
9. 不因为工作树存在 `??` 就把 pre-existing untracked 文件归因于当前工作。
10. 不为单 candidate 重跑整个 500+ suite；当前协作模式要求批量推进、定向测试、milestone 才 full-suite。
11. 不提前实现当前 roadmap 未批准的新 OOB capability。
12. 不进入 A5，直到当前 A4 closure 明确完成。

---

## 16. Invariants

### Security / Architecture

[DECISION]

- single physical executor/path
- single canonical HTTP egress
- single evidence chain
- no detector self-promotion
- only PromotionGate may transition to `CONFIRMED`
- Technical Truth ≠ Bounty Eligibility
- Independent Verification must be genuinely independent
- human final approval/manual submission
- Fixture ≠ Authorized Live Canary
- no automatic target/method expansion
- no weaponization/auto-pwn
- no second state machine

### Engineering

[FACT / DECISION]

- Red → Green → Refactor
- pinned Aimy commit remains immutable baseline
- payload snapshots used for parity must be deterministic/frozen
- tests are behavior contracts, not disposable obstacles
- production source and test infrastructure must remain conceptually separated
- repository directory conventions are engineering contracts; no arbitrary restructuring

---

## 17. Open Issues

### OI-01 — A4 closure ledger needs refresh

**Impact**
Current 46/148 is derived from historical closure + later migrations, not a freshly recomputed ledger.

**Known**
- A2 total = 148
- historical closure completed basis = 42
- four subsequent migrations completed

**Unknown**
- exact current provenance coverage / candidate status after NEXT-17

**Next Verification**
Read current migration map + provenance + destination files and regenerate closure.

---

### OI-02 — Canonical OOB capability absent

**Impact**
Aimy OOB detector portions cannot be faithfully migrated without architectural expansion.

**Known**
- Axiom has no DNS/UDP/callback interaction subsystem.
- SQLi-OOB and CMDi OOB non-core remain deferred.

**Unknown**
- future product need/roadmap authorization for a canonical OOB subsystem

**Next Verification**
Only if roadmap explicitly promotes OOB capability.

---

### OI-03 — Reasoning module may not have production consumers

**Known**
NEXT-9 found zero production call sites referencing old or new ReasoningEngine outside its own module.

**Impact**
Capability exists but may be a passive canonical module.

**Unknown**
Whether future production workflow should consume it.

---

### OI-04 — Five XPASS remain

**Impact**
Test semantics are not fully normalized.

**Priority**
Low. Do not interrupt migration throughput solely for this.

---

### OI-05 — Full suite after XSS is unverified

**Known**
NEXT-17 ran focused XSS tests only.

**Unknown**
Whether latest XSS changes interact with unrelated suite.

**Resolution**
Run at next milestone/batch boundary, not per-candidate.

---

### OI-06 — Final git state

**Unknown**
Current exact `git status --short`, branch, HEAD, staged state, and pre-existing unrelated changes were not directly accessible to this handoff generator.

---

## 18. Environment / Toolchain

[FACT from verified project history]

- OS: Linux Mint 22.3 Cinnamon
- Python project model: `uv` workspace
- Rust workspace: present
- Python tests: `uv run pytest -q`
- Linting: `ruff`
- Aimy pinned snapshot: `/tmp/aimy-ext`
- Aimy snapshot generation has been used for deterministic payload parity

[UNKNOWN]
- exact Python version
- exact Rust toolchain version
- exact uv version
- exact ruff version
- exact dependency lock versions
- current environment variables
- external services available at handoff time
- model/runtime version used inside Pi
- current shell/session environment

Do not guess these values. Read project configs / lockfiles / tool version commands when reproducibility requires them.

---

## 19. Roadmap

[FACT / DERIVED]

### Phase A — Foundation / baseline
- Aimy source pinning
- capability inventory
- migration map
- provenance

### Phase B — Core capability migration
- Skills / knowledge
- detectors
- payload/semantic reasoning
- canonical reasoning
- high-value P0/P1 gaps

### Phase C — A4 closure
[TODO]
- finish remaining high-value migration-next candidates
- refresh candidate-level closure ledger
- resolve only justified review items
- maintain deferred/rejected boundary

### Phase D — Deferred architectural capability
[TODO]
- canonical OOB subsystem only if separately approved by roadmap
- corresponding correlation/evidence/verification architecture

### Phase E — A5
[TODO]
- only after A4 closure is proven
- do not enter early

---

## 20. Recovery Protocol

新 AI 接手后必须严格：

```text
1. Read HANDOFF.md
2. Read current source files relevant to CURRENT OBJECTIVE
3. Read relevant tests
4. Verify Last Known Good State
5. Inspect current git/worktree state
6. Compare source against this handoff for drift
7. Reconcile conflicts using latest verifiable source/test evidence
8. Execute ONLY NEXT SINGLE ACTION
```

### Conflict rules

If HANDOFF conflicts with source:

```text
Do not guess.
Record conflict.
Use latest verifiable source evidence.
```

If HANDOFF conflicts with tests:

```text
Check latest real tests first.
```

If information is insufficient:

```text
UNKNOWN
```

Never convert UNKNOWN to an inferred fact.

---

## 21. AI Collaboration Protocol

### Human / AI execution model

[FACT]

当前实际协作方式：

```text
AI
 ↓
给出可直接执行的工程指令
 ↓
Pi Agent 执行
 ↓
用户回传真实 stdout/stderr
 ↓
AI 验收
 ↓
下一动作
```

### Current optimization

[DECISION]

由于每次 Pi 执行/回传成本高（用户明确反馈一次完整结果约 20 分钟），协作方式已改变为：

- 批量处理 3–4 个同类 candidate
- 每 candidate 做最必要的定向 RED → GREEN
- 不逐 candidate 跑 full suite
- batch/milestone 才做 broad/full regression
- 遇真实 architecture blocker 才暂停该 candidate；同批其它 candidate 可继续

### Language

[FACT]
中文优先。

### Execution preference

[FACT]
项目历史偏好：
- Python：`uv`
- Rust：`cargo`
- Node：`pnpm`

### Important

[DECISION]
不要假设任何命令成功；必须依据真实回传结果验收。

---

## 22. AI Output Format Protocol

新 AI 默认按：

### 1. 当前目标
只说当前 batch / candidate。

### 2. 黄金标准出处溯源
指出所依赖的 canonical source/test/ADR。

### 3. 原理与解说
只解释足以指导当前动作的内容。

### 4. 执行内容
给出可直接执行的命令/修改指令。

### 反馈要求

每轮只等待当前 batch 的真实结果。

[DECISION]
不要回到“每个 candidate 都先写一份长考古报告”的低吞吐模式，除非该 candidate 出现新架构类型或真正 blocker。

---

## 23. Security / Sensitive Data Boundary

[DECISION]

HANDOFF 不得包含：
- token
- password
- private key
- cookie
- real credential
- unnecessary personal data
- unnecessary live target identifiers

复现需要的信息只写成：
- `redacted`
- `fixture`
- `mock`
- `localhost`
- `environment variable`

[DECISION]
正式 bounty submission 保留 human final review/manual submission，不在 handoff 中记录真实凭据或自动提交策略。

---

## 24. Reproducibility Status

**CONDITIONALLY REPRODUCIBLE**

### Why

[FACT]
可复现核心条件已有：
- pinned Aimy commit/tree
- migration map / manifest / inventory
- deterministic payload snapshot methodology
- Axiom canonical transport contract
- targeted tests and migration artifacts
- recent full-suite LKG

但不是 `FULLY REPRODUCIBLE`，因为：

[UNKNOWN]
- 当前 final git HEAD/status 未直接读取
- XSS NEXT-17 后尚未重新执行 full suite
- exact toolchain/dependency versions 未在当前 handoff 中完整核验
- 当前最新 provenance/closure ledger 尚未重新审计

---

## 25. Handoff Self-Check

| Check | Result |
|---|---|
| 新 AI 是否知道当前到底在做什么？ | YES |
| 是否知道最后一次完整成功状态？ | YES |
| 是否知道最近修改了哪些已知文件？ | YES，最终 git 分类仍 UNKNOWN |
| 是否知道为什么这么设计？ | YES |
| 是否知道不能破坏什么？ | YES |
| 是否知道当前唯一下一步？ | YES |
| 是否知道当前阶段不能做什么？ | YES |
| 是否知道如何运行测试？ | YES |
| 是否知道哪些信息尚未确定？ | YES |
| 是否能在上下文丢失后恢复？ | YES，前提是先按 Recovery Protocol 验证源码/测试 |

### Final restoration anchor

```text
A2 pinned baseline
    ↓
148 candidate records
    ↓
A4 core migration
    ↓
Known completed basis ≈ 46 / 148  [DERIVED; refresh ledger before relying]
    ↓
Last full-suite LKG:
515 passed / 17 xfailed / 5 xpassed / 0 failed
    ↓
Latest focused migration:
XSS 27 passed / 0 failed
    ↓
CURRENT OBJECTIVE:
Batch remaining P0/P1 core detectors
    ↓
NEXT SINGLE ACTION:
Select next 3–4 high-value pure detector candidates and execute one batch RED→GREEN
```

---

## 26. Canonical Continuation Rule

> **新 AI 不应该重新设计 Axiom。**
>
> 它应该：
>
> `Read HANDOFF`
> → `verify source/tests`
> → `reconcile drift`
> → `continue CURRENT OBJECTIVE`
> → `execute NEXT SINGLE ACTION`
>
> 只有新的源码事实、测试事实、正式 ADR/roadmap 或明确授权改变了架构不变量，才可以推翻已有 Architecture Decisions。

---

## Evidence Quality Note

[FACT]

本 HANDOFF 是**会话状态快照**，不是当前仓库的实时扫描结果。生成它的 AI 在当前环境无法直接访问 `/home/zhz/Axiom`；因此凡涉及最终 git state、当前 exact source contents、最新 full-suite result 的部分都显式标为 `[UNKNOWN]` 或“last known”。

后续 AI 的第一责任不是相信本文件，而是：

**用真实源码和测试验证本文件，然后继续。**
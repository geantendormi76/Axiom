# Phase 6 Canary Implementation Gap Audit

> **Document Status**: `AUDIT-ONLY / NO-IMPLEMENTATION`
> **Generated**: 2026-10-11 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Audit Method**: 只读审计生产源码（`git diff` 确认未触碰任何代码）；**不实现、不修改、不生成授权、不执行 Canary、不访问网络**。
> **Predecessors**（Phase 6 Canary 契约链，均为 `docs/ai/` 文档）:
> - `PHASE6-CANARY-READINESS.md`（准入 / 退出 / 开放决策）
> - `CANARY-AUTHORIZATION-CONTRACT.md`（Authorization Artifact + 边界 + 缺失授权 BLOCKED）
> - `CANARY-GATE-VERIFICATION-CONTRACT.md`（四阶段 Gate 链 + Fail-Closed + 反向用例）
> - `CANARY-AUDIT-RECORD-CONTRACT.md`（Decision Record Schema + Append-only + 人工边界）
> - `CANARY-EXECUTION-LIFECYCLE-CONTRACT.md`（8 状态机 + 转移规则 + 安全停止 + 最终证据包）

---

## 0. Audit Scope & Evidence Basis

审计范围 = 核对 5 份契约文档与实际生产代码的映射。证据来源（全部只读）：

```text
python/packages/core/src/axiom/brain/scope.py
  - CanaryAuthorizationRecord (L66) / is_valid_for (L120) / authorized_subdomains (L86)
  - _SUPPORTED_ENGAGEMENT_TYPES = {READ_ONLY_CANARY} (L219) / _DEFAULT_ENGAGEMENT_TYPE (L221)
  - load_authorization_record (L224) 默认路径 configs/local/authorized_canary.json，缺失返回 None
  - RoEEnforcementGate.assert_allowed (L359) 步骤1-5（主机精确匹配 / 只读硬上限 / 排除路径 /
    授权记录覆盖 / 有效期窗口）
python/packages/core/src/axiom/verifier/fresh_verifier.py
  - FreshSandboxVerifier (L74) / verify_poc (L92) / session_fingerprint (L104)
python/packages/core/src/axiom/gates/verification.py
  - PromotionGate (L203) / promote (L273) 唯一晋级边 / IndependentVerifier (L63) 自验证拒绝
python/packages/core/src/axiom/gates/bounty_eligibility.py
  - BountyEligibilityGate (L90) / evaluate (L94)
python/packages/core/src/axiom/audit/checkpoint.py
  - AuditCheckpoint (L83) / save_atomic (L149)
python/scripts/run_targeted_audit.py
  - --max-tasks (L72, default 1) / pipeline 接线 L144/146/281/289/297/365 / execution.jsonl (L346)
```

> 结论前提：生产**构建块（building blocks）**大多已实现并接入 `run_targeted_audit.py` 管线；
> 但 Phase 6 特有的**编排层**（状态机 / 逐门禁决策记录 / 最终证据包 / 安全停止）仍为**文档-only**。

---

## 1. Contract → Implementation Mapping (契约 → 实现映射)

图例：`IMPLEMENTED` 代码已落地且与契约一致 · `PARTIAL` 部分落地 / 未完全对齐契约 · `MISSING` 仅文档、无代码入口。

```text
Authorization Contract
        |
        v
[IMPLEMENTED] CanaryAuthorizationRecord + load_authorization_record
    scope.py:L66 / L224
    - engagement_type 白名单 Fail-Closed (L284-289) ✓
    - 默认路径 configs/local/authorized_canary.json，缺失返回 None（Fail-Closed）✓
    - authorized_subdomains 精确匹配 (L86 / L120-131) ✓
    - 缺省 READ_ONLY_CANARY，不伪造/example 记录 ✓
    注意：文件当前不存在（configs/local/ 仅 .gitkeep）→ 运行时返回 None → RoE Fail-Closed

        |
        v
Gate Verification Contract
        |
        v
[IMPLEMENTED] RoEEnforcementGate.assert_allowed (scope.py:L359)
    - 步骤1 主机精确匹配 + 规范化 ✓
    - 步骤2a READ_ONLY_CANARY GET/HEAD 只读硬上限 ✓
    - 步骤2 动词白名单 + 破坏性拦截 ✓
    - 步骤3 排除路径黑名单 ✓
    - 步骤4 授权记录覆盖 is_valid_for() ✓
    - 步骤5 有效期闭区间 [authorized_at, valid_until] ✓
    - 触网前一毫秒 Fail-Closed（抛 AuthorizationPrerequisiteError / OutOfScopeError）✓
    - 非白名单 engagement_type 不被 allowed_methods 绕过（L436-441）✓

        |
        v
Audit Record Contract
        |
        v
[PARTIAL] AuditCheckpoint + execution.jsonl (checkpoint.py:L83 / run_targeted_audit.py:L346)
    - execution.jsonl 实时落盘（通过 trace_recorder.finalize_task）✓ 存在
    - save_atomic 原子检查点 ✓ 存在
    - ✗ 未对齐 CANARY-AUDIT-RECORD-CONTRACT 的 Decision Record Schema：
      无 per-ALLOW/BLOCK 决策记录、无 gate_factors 四布尔、无 invariant_checksum、
      无 decision/reason 字段。当前落盘为任务/coverage 级 trace，非门禁决策级。

        |
        v
Execution Lifecycle Contract
        |
        v
[MISSING] 8 状态机 (REQUESTED→AUTHORIZED→VALIDATED→RUNNING→STOPPED/COMPLETED/FAILED)
    - ✗ 无显式状态机代码；run_targeted_audit.py 为线性 pipeline，无 state 对象
    - ✗ Safety Stop Contract 未实现（仅 --max-tasks 切片，无自动停止条件逻辑）
    - ✗ Final Evidence Package 未产生（无 authorization_reference/audit_record/
      verification_result/scope_snapshot 终态打包）
    - ✓ --max-tasks default=1（L72）与 Rate 约束部分对应，但非契约定义的安全停止

        |
        v
Supporting Blocks (wired into pipeline)
        |
        v
[IMPLEMENTED] FreshSandboxVerifier (fresh_verifier.py:L74, 调用 L281)
    - session_fingerprint / session_seed 新鲜会话重放 ✓
[IMPLEMENTED] IndependentVerifier (verification.py:L63, 调用 L146)
    - originator != verifier 自验证拒绝 ✓
[IMPLEMENTED] PromotionGate single promotion edge (verification.py:L203/273, 调用 L289)
    - NEEDS_VALIDATION→CONFIRMED 唯一晋级边 ✓
[IMPLEMENTED] BountyEligibilityGate (bounty_eligibility.py:L90, 调用 L297)
    - evaluate() 7-Question 资格 ✓
```

### 映射小结
| 契约 | 标记 | 关键缺口 |
|---|---|---|
| Authorization | IMPLEMENTED | 文件不存在（运行时 None → Fail-Closed） |
| Gate Verification | IMPLEMENTED | 无 |
| Audit Record | PARTIAL | 落盘未对齐 Decision Record Schema |
| Execution Lifecycle | MISSING | 状态机 / 安全停止 / 最终证据包均无代码 |
| Verifier / Promotion / Bounty | IMPLEMENTED | 已接入管线 |

---

## 2. Runtime Gap (运行时缺口)

```text
只有文档（无代码入口）:
  - 8 状态机 (REQUESTED/AUTHORIZED/VALIDATED/RUNNING/STOPPED/COMPLETED/FAILED)
  - State Transition Rules（不可回退语义）
  - Safety Stop Contract（自动停止条件 / 谁可停止 / 停止后记录）
  - Final Evidence Package（终态四关联）

已有代码（IMPLEMENTED）:
  - CanaryAuthorizationRecord / load_authorization_record / RoEEnforcementGate
  - FreshSandboxVerifier / IndependentVerifier / PromotionGate / BountyEligibilityGate
  - AuditCheckpoint / execution.jsonl / --max-tasks 切片

没有入口（MISSING / 未接线）:
  - 无 canary 状态机入口（run_targeted_audit.py 无 state 对象 / 无 ALLOW/BLOCK 决策写入）
  - 无 per-gate decision record 写入 execution.jsonl（仅 trace + checkpoint）
  - 无 final evidence package 生成器
  - 无 safety stop 自动触发逻辑（仅 --max-tasks 硬切片）
```

> **核心运行时缺口**：生产具备所有**构建块**且已接入 `run_targeted_audit.py` 管线，
> 但**缺少将 5 份契约编排为单一 canary 执行管线的编排层**。契约文档先于实现落地，
> 编排层（状态机 + 逐门禁决策记录 + 最终证据包 + 安全停止）尚未实现。

---

## 3. Security Boundary Gap (安全边界缺口)

| 检查项 | 状态 | 证据 |
|---|---|---|
| **Fail Closed 是否存在** | ✅ 存在 | RoEEnforcementGate 在物理发包前抛错（scope.py:L370/406/424/438/448）；load_authorization_record 缺失返回 None；JSON 非法/必填缺失抛 ValueError 不伪造 |
| **Audit 是否真实落盘** | ⚠️ 部分 | execution.jsonl + save_atomic 真实落盘（run_targeted_audit.py:L346 / checkpoint.py:L149）；但**未对齐** Audit Record Contract 的 Decision Record Schema（逐 ALLOW/BLOCK 决策 + invariant_checksum 缺失） |
| **Authorization 是否真实读取** | ✅ 真实读取 | load_authorization_record 读 configs/local/authorized_canary.json，缺失返回 None（scope.py:L224）；**但文件当前不存在**（configs/local/ 仅 .gitkeep） |
| **Scope 是否真实校验** | ✅ 真实校验 | 主机精确匹配 + 规范化 + 排除路径 + 只读硬上限（scope.py:L359-448）；相似域名/大小写/尾随点字符串区分（_normalize_host L41） |
| **Verifier 是否真实绑定** | ✅ 真实绑定 | FreshSandboxVerifier 新鲜会话重放（fresh_verifier.py:L103-104，调用 L281）；IndependentVerifier 自验证拒绝（verification.py:L83-85，调用 L146）；PromotionGate 唯一晋级边（调用 L289） |

### 边界缺口结论
- **强**：Fail-Closed、Scope 校验、Verifier 绑定、Authorization 真实读取（缺文件时 Fail-Closed）—— 四项均扎实。
- **弱**：Audit 落盘**未对齐**契约 Schema（PARTIAL）；这是放行前必须补齐的缺口。

---

## 4. Phase 6 Entry Decision (Phase 6 准入决策)

### 判定：`BLOCKED`

**两个独立阻塞项**（满足任一即 BLOCK，现两者并存）：

```text
阻塞 1 — 真实授权 artifact 不存在
  configs/local/authorized_canary.json 不存在（configs/local/ 仅 .gitkeep）
  → load_authorization_record 返回 None → RoE Fail-Closed
  → 无法执行任何真实 Canary（无授权即无执行）

阻塞 2 — 编排层实现缺失
  - 8 状态机（CANARY-EXECUTION-LIFECYCLE-CONTRACT）无代码入口
  - per-gate decision record 未落盘（CANARY-AUDIT-RECORD-CONTRACT PARTIAL）
  - Final Evidence Package / Safety Stop 无实现
```

### 为何不是 `READY WITH CONDITIONS`
"CONDITIONS" 暗示minor 修复即可放行。当前两阻塞项均为**结构性缺失**：
- 阻塞 1 需人工落地真实授权（外部输入，非代码可自决）；
- 阻塞 2 需实现整套编排层（状态机 + 决策记录 + 最终证据包 + 安全停止），非 minor 修复。
故降级为 `BLOCKED`。

### 已就绪（放行后可快速收敛的部分）
- 所有构建块（scope gates / verifiers / promotion / bounty）已实现并接入管线；
- 5 份契约文档齐备，可作为实现验收基准；
- Audit 落盘基础设施（execution.jsonl + checkpoint）存在，仅需对齐 Schema。

---

## 5. 保持人工决策边界 (Human-in-the-Loop)

> **本审计不自行决定进入 Canary。** 以下决策留给人工：

```text
[ ] 是否落库真实授权（configs/local/authorized_canary.json）
    → 需人工核验授权 A–D 条件（HANDOFF §0.1），不得以示例模板/过期记录推断。
[ ] 是否实现编排层（状态机 / 决策记录 / 最终证据包 / 安全停止）
    → 属工程实现决策，需按契约文档落地后重跑本审计。
[ ] Phase 6 是否放行（BLOCKED → PROCEED）
    → 依赖阻塞 1 + 阻塞 2 均解除，且通过 Phase 6 Exit Gate（零越界 / 公网新鲜复现 / 人工复核认证）。
```

**纪律核对**：
- ✅ 仅新增 `docs/ai/PHASE6-IMPLEMENTATION-GAP-AUDIT.md`（只读审计，未实现）。
- ✅ 未修改 `python/packages/core/**`、`python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 未创建 `configs/local/authorized_canary.json`。
- ✅ 不执行 Canary；不访问真实目标；不访问网络；不自动批准授权。
- ✅ 不执行代码重构；不新增 Atomic Task 编号。

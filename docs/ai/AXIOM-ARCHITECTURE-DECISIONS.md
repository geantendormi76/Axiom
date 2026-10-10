# 🛡️ Axiom Canonical Architecture Decisions Register (ADR D1–D7)
> **状态模型**：FROZEN TARGET ARCHITECTURE + EXPLICIT CONFORMANCE GAPS  
> **基准日期**：2026-10-06  
> **生效范围**：全局 Monorepo (Rust crates/ + Python packages/ + Node packages/)

---

## AD-01 (D1) — Product Boundary & Identity
- **架构决策**：`FROZEN`
- **实现符合性**：`CONFORMANT`
- **验证状态**：`VERIFIED`
- **决策内核**：Axiom 是专属于 Pi Agent 的安全研究能力平台 (Security Research Capability Platform)，提供受限、证据驱动的底层执行能力；Axiom 绝不是第二通用智能体，不拥有通用研究意图。
- **控制分立**：Pi 拥有通用意图与方向；Axiom 拥有受限执行；Axiom Core 拥有安全策略与交战底线；Human 独占最终授权与提交批准。
- **符合性缺口**：无。历史白皮书中的旧术语已作为历史语义归档。

---

## AD-02 (D2) — Pi ↔ Axiom Skill & Tool Contract Boundary
- **架构决策**：`FROZEN`
- **实现符合性**：`PARTIAL`
- **验证状态**：`PARTIAL`
- **决策内核**：完全遵循官方 Agent Skills Specification (`.agents/skills/*/SKILL.md`)。技能仅承载 SOP 与声明式元数据，不拥有直接主机 Shell 权限；所有发包操作必须收敛为强类型 `ToolRequest`。
- **符合性缺口 (Gap)**：
  - `[P1 GAP]` **解析不等于强制执行 (Parsing ≠ Enforcement)**：当前 `SkillRegistry` 能够解析 `allowed-tools`，但 `ToolGateway` 尚未实现针对当前激活技能工具白名单的物理权限拦截检查 (Capability Enforcement)。

---

## AD-03 (D3) — Research Engine ↔ Axiom Core Boundary
- **架构决策**：`FROZEN`
- **实现符合性**：`CONFORMANT (Wording Corrected)`
- **验证状态**：`VERIFIED`
- **决策内核**：Research Engine 负责启发式搜索与变异生成；Axiom Core 统管物理网络出口、证据内核与审计。套接字 `raw_bytes` 与 `content_hash` 是唯一真值，图谱为只读单向投影。
- **权属修正**：
  - `AbortSignal` 状态实体定义于 `axiom.brain.loop_types`（属于 Research Engine 域）；
  - Axiom Core 拥有的是**外部取消触发权 (External Abort Authority)**，而非直接拥有该循环内部状态对象。
- **符合性缺口**：无。

---

## AD-04 (D4) — Rust / Python / Node Language Ownership Matrix
- **架构决策**：`FROZEN`
- **实现符合性**：`PARTIAL`
- **验证状态**：`VERIFIED (IPC Contract)`
- **决策内核**：
  - **Rust (`crates/*`)**：子进程生命周期监督器 (Process Supervisor)、批处理编排器、审计聚合战报 (`AuditReport`)；
  - **Python (`python/*`)**：科学研究、AI/AST 推演、物理工具网关、证据内核与确权门禁；
  - **Node.js (`node/*`)**：无头 Agent Harness 脚手架与 CLI 扩展工具，坚决排除前端 UI 杂音。
- **符合性缺口 (Gap)**：
  - `[P2 GAP]` Node.js 域目前仅为最小骨架 (`WorkspaceManifest`)，其实际 Agent Harness 运行时成熟度仍处于起步阶段，不能假定已具备完整能力。

---

## AD-05 (D5) — Single Physical Execution Path & Tool Expansion Gate
- **架构决策**：`FROZEN`
- **实现符合性**：`NON-CONFORMANT` 🔴 P0
- **验证状态**：`FAIL`
- **决策内核**：系统内仅允许唯一物理发包通道，未来扩展工具（FFUF, NUCLEI, KATANA, PLAYWRIGHT）必须遵循五大统一铁律（强类型输入、前置 RoE、凭据隔离、原始字节物证、默认 TLS）。
- **符合性缺口 (Gap)**：
  - `[P0 GAP]` **存在第二物理网络出口**：`JavaScriptDownloader` (`axiom/recon/download.py`) 直接使用了 `httpx.Client.get()` 出网，未接入 `Tool Gateway`，并形成了独立的 `DownloadRecord` / `manifest.jsonl` 采集链，直接违反单一物理路径原则。后续必须重构收敛至 Tool Gateway。

---

## AD-06 (D6) — Canonical Fact Lineage & Anti-Inversion Gates
- **架构决策**：`FROZEN`
- **实现符合性**：`PARTIAL` 🔴 P0
- **验证状态**：`PARTIAL`
- **决策内核**：不可逆因果链：`Raw Bytes ➔ ToolResult ➔ EvidenceRecord ➔ Oracle ➔ Candidate (NEEDS_VALIDATION) ➔ PoCSpecification ➔ FreshSandboxVerifier ➔ IndependentVerifier (禁止自复核) ➔ PromotionGate ➔ FindingRecord.CONFIRMED ➔ BountyEligibilityGate`。时序严禁倒置，两权绝对分立。
- **符合性缺口 (Gap)**：
  - `[P0 GAP]` **生产主链独立复核断链与时序倒置**：`run_targeted_audit.py` 在通过双盲复验后，未显式调用 `IndependentVerifier.verify()`（手动伪造了 VerificationSummary），且在调用 `PromotionGate` 之前提前赋予了 `CONFIRMED`，导致 `PromotionGate` 变成了事后断言而非晋级法官。

---

## AD-07 (D7) — Real Authorized Target MVP Slice & Live Canary Boundary
- **架构决策**：`FROZEN`
- **实现符合性**：`CONFORMANT`
- **验证状态**：`EXTERNAL_PREREQUISITE_REQUIRED`
- **决策内核**：轨道 A (本地确定性测试桩) 与轨道 B (外网真实目标) 绝对分离。外部金丝雀严格实行“七个一”垂直切片，只读优先，必须经由人工终审签字后方可手动提交。
- **权属与安全修正**：
  - `ikuai8.com` 在仓库中仅作为测试用例参考，其真实授权状态属于**外部前置依赖 (`[EXTERNAL AUTHORIZATION REQUIRED]`)**，不能视为代码已证明的事实；
  - 破坏性操作受 RoE 策略严格管控（“除非当前策略显式授权，否则默认拦截”），而非全局死锁。
- **符合性缺口**：无。
- **补充契约**：授权有效期窗口铁律见 ADR 0008 (`0008-authorization-effectiveness-window.md`)，作为 D7 版本化补充契约已在 `RoEEnforcementGate` 落地。
- **补充契约**：READ_ONLY_CANARY 只读方法硬上限见 ADR 0009 (`0009-read-only-canary-method-policy.md`)，作为 D7 版本化补充契约已在 `RoEEnforcementGate` 落地。
- **补充契约**：生产外部授权类型白名单与失败关闭契约见 ADR 0010 (`0010-authorization-engagement-type-whitelist.md`)，作为 D7 版本化补充契约已在 `load_authorization_record()` 与 `RoEEnforcementGate` 落地。
- **补充契约**：主机授权范围精确匹配铁律见 ADR 0011 (`0011-host-scope-exact-match.md`)，作为 D7 版本化补充契约已在 `CanaryAuthorizationRecord` 与 `RoEEnforcementGate` 落地；主域授权默认只覆盖精确主机，子域须显式授权。


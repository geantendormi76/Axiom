# Phase 6 Canary Readiness Decision Preparation

> **Document Status**: `DECISION-PREP / READ-ONLY`
> **Generated**: 2026-10-10 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Predecessor**: `docs/ai/POST_A17_HARDENING_STATUS.md` (freeze-check snapshot)
> **Constraint**: 本文档为**决策准备件**，**不修改任何生产代码 / 测试 / ADR**，**不访问网络**，**不新增 Atomic Task 编号**。

---

## 0. Authority Source (本决策件依据)

```text
优先级 1  物理代码与测试证据（A17 联合回归 47 passed；ADR 0007/0008/0009/0010/0011 强制执行点）
优先级 2  ADR Register（0007 Live Canary Boundary / 0008 有效期窗口 / 0009 只读硬上限
          / 0010 授权类型白名单 Fail-Closed / 0011 主机范围精确匹配）
优先级 3  已认证阶段退出证据（A0–A17 封板；47 项核心联合回归）
优先级 4  路线图 `docs/adr/AXIOM-ROADMAP.md` Phase 6 退出门槛
优先级 5  `HANDOFF.md` 操作快照（Phase 6 状态 `[BLOCKED]`，授权 A–D 条件）
```

> 注：权威路线图实际位于 `docs/adr/AXIOM-ROADMAP.md`（`docs/ai/AXIOM-ROADMAP.md` 不存在）。
> ROADMAP 头部将 `Phase 1 (D2)` 标为 CURRENT，而 HANDOFF 反映 D7 硬化已完成、已进入 Phase 6 门前——
> 此文档漂移按 §0.2 优先级由 ROADMAP 裁决，**非本决策件范围**。

---

## 1. Current Frozen State

### A17 COMPLETE — Bounty Delivery Pipeline 已封板
- **状态**：`COMPLETE`。`HANDOFF.md` §8 / §20 将 A17 标记 `[x] 完结`。
- **已验证能力**：
  - 7-Question 赏金资格审查、两权分立（`Verdict.CONFIRMED != BountyEligibilityStatus.ELIGIBLE`）。
  - 8 大法定交付物原子投影：OASIS SARIF 2.1.0、OpenSSF OpenVEX 0.2.0、HackerOne 草稿包、
    `findings.json`、`REPORT.md`、`FINDINGS-DETAIL.md`、`NEEDS-VALIDATION.md`、`coverage-summary.md`。
  - 核心联合回归 `47 passed in 20.40s`（`test_aimy_a17_bounty_pipeline.py` 5 passed）。
- **投影链只读性**：`ReportProjector` 对 `FindingRecord` 序列**只读投影**，不写入、不网络（ADR 0007 准则与 Phase 5 退出门槛）。

### Hardening Findings Status（Post-A17 硬化审计，未编号）
| Finding | 类别 | 状态 | 证据 |
|---|---|---|---|
| Finding 1 — Evidence Provenance | `BountySubmissionPackage.evidence_summary` 空 `evidence_refs` 语义 | `RESERVED`（修复已落地未入基线） | 显式 `Evidence references: (none)`；`test_06` 已对齐 |
| Finding 2 — Trace Fidelity | 投影链静默丢弃 `FindingRecord.trace` | `RESERVED`（修复已落地未入基线） | 新增 `trace` 字段 + `## Program Trace` 段 |
| Finding 3 — Empty Evidence Semantic | 空证据必须明确失败/空语义，禁止伪造 | `RESERVED`（修复已落地未入基线） | 显式 `(none)`；`test_bounty_submission_empty_evidence_semantics_contract.py` 全绿 |

> 三项修复均位于未提交的 `models.py`（`axiom.reporting`，交付投影层，非扫描器/执行器核心）。
> 详细判定见 `docs/ai/POST_A17_HARDENING_STATUS.md` §3。

---

## 2. Canary Entry Preconditions (Phase 6 准入检查清单)

依据 `ROADMAP` Phase 6 退出门槛 + ADR 0007/0008/0009/0010/0011 强制执行点逐项核对。
**`[x]` = 已在轨道 A / D7 硬化中物理证实；`[ ]` = 待 Phase 6 实线复验；`[!]` = 存在前置阻塞。**

```text
[ x ] PromotionGate single promotion edge
      全局唯一晋级边：仅 PromotionGate.promote() 产生 Verdict.CONFIRMED；
      拒绝自我复核、拒绝公共首页 200 回退（ADR 0007 准则 4 + ADR 0006）。

[ x ] IndependentVerifier boundary
      独立复核法官身份隔离（originator != verifier）；双盲物理重放（ADR 0007 准则 4）。

[ x ] Evidence provenance
      Finding 1/3 修复已落地：空 evidence_refs 显式 (none)，禁止伪造证据内容；
      物证由 raw_bytes + SHA256 content_hash 唯一锁定（Invariant: 物证抗篡改律）。

[ x ] Trace fidelity
      Finding 2 修复已落地：BountySubmissionPackage 携带 trace，
      render_markdown() 输出 `## Program Trace`（`[TYPE] file:line (scope) — description`）。

[ x ] Submission package rendering
      BountySubmissionPackage.compose_from_finding() → render_markdown() 全绿；
      A17 8 大交付物投影回归通过。

[ x ] RoE enforcement
      ADR 0010 engagement_type 白名单 Fail-Closed（仅 {READ_ONLY_CANARY}）；
      ADR 0009 GET/HEAD 只读硬上限；ADR 0008 授权有效期闭区间；
      ADR 0011 主机范围精确匹配（取交集，运行时只能收紧不能扩大）。

[ x ] Scope isolation
      ResearchScope.allowed_subdomains ∩ authorization_record.authorized_subdomains；
      本地回环 (127.0.0.1/localhost/::1) 与公网目标物理分离（ADR 0007 双轨分立 P12）。

[ x ] Network boundary
      单一物理出口：HttpTransport → CurlToolAdapter → POSIX curl（-K 凭据隔离）；
      无裸 Socket / 第二传输层（ADR 0005 单一物理出口律）。

[ ! ] Explicit authorization record  (Phase 6 前置阻塞)
      configs/local/authorized_canary.json 不存在；
      唯一示例 configs/examples/authorized_canary.example.json 已过期 (2026-01-02)
      且自注「非真实授权证明」。→ 见 §5 Open Decisions 条件 A。
```

---

## 3. Canary Scope Proposal

严格遵循 ADR 0007 **"七个一"垂直金丝雀切片**铁律与双轨分立原则。

### 允许 (Allowed)
- **authorized controlled canary**：仅 `READ_ONLY_CANARY` 授权类型、合法书面授权记录
  （`CanaryAuthorizationRecord` 存在且有效，ADR 0008/0010）。
- **单切片**：1 授权目标 (`ikuai8.com`) · 1 份法定交战规则 · 1 组低权限/匿名主体画像
  (`AuthPrincipal` / `IdentityMatrix`) · 1 组假说族（如 `H-AUTH-1`）· 1 匹配技能剧本
  （如 `api-authorization-bola`）· 1 受限单步任务（`--max-tasks 1`, Rate ≤ 1 req/s）·
  1 份人工终审草稿。
- **只读优先**：仅 `GET` / `HEAD` 或只读探针；破坏性动词默认一票否决（ADR 0009）。
- **公网保鲜复验**：`FreshSandboxVerifier` 使用全新网络请求会话重放，稳定复现才晋级（ADR 0007 准则 4）。
- **人工终审提交**：`BOUNTY-SUBMISSION.md` 草稿仅交付人工安全研究员物理复现核验后手动提交
  （Human-in-the-Loop，ADR 0007 准则 + `test_aimy_a16_canary_verification.py`）。

### 禁止 (Forbidden)
- **unrestricted live target**：未签署法定授权协议 / 未划定 SRC 范围的目标严禁配置为
  `target_domain`；命中第三方外链/CDN 公共节点/非标资产，前置抛 `OutOfScopeError`（ADR 0007 准则 5）。
- **autonomous submission**：绝对禁止全自动提交；系统定位为"证据固化与草稿准备机架"，
  非"自动化提交机器人"。
- **bypass verification**：拒绝自我复核、拒绝公共首页 200 回退、拒绝瞬态网络波动造成的假阳性；
  必须双盲纯净重放（ADR 0007 准则 4）。
- **跨切片广谱扫描**：严禁跨端点、全自动、并发 Fuzzing 倾陷生产目标（ADR 0007 准则 2）。
- **白名单绕过**：非白名单 `engagement_type` 不得被 `allowed_methods` 配置绕过（ADR 0010 §2.3）。

---

## 4. Exit Criteria (Phase 6 退出门槛)

依据 `ROADMAP` Phase 6 Exit Gate。

### PASS → 进入 Phase 6（放行为 `PROCEED`）
同时满足：
1. **Explicit authorization record 存在且有效**：`configs/local/authorized_canary.json` 落库，
   `engagement_type ∈ {READ_ONLY_CANARY}`、有效期闭区间内、子域在授权记录与运行时范围交集中。
2. **Zero out-of-scope requests**：零越界物理出网记录（RoE 触网前一毫秒硬拦截，ADR 0011）。
3. **Fresh verification reproduced on live wire**：公网真实线路上 `FreshSandboxVerifier`
   全新会话稳定复现，且满足业务特征标记匹配。
4. **Human review record certified**：人工复核记录获认证（独立研究员物理复现 + 签字）。
5. **Negative bypass tests PASS**：ADR 0010 白名单 Fail-Closed、ADR 0009 只读硬上限、
   ADR 0011 精确匹配的反向拦截测试全绿（`test_d6_live_canary_negative_contract.py`、
   `test_authorization_loader_contract.py`）。

### FAIL → 返回 hardening
任一不满足则回退：
- 授权记录缺失/过期/自证「非真实授权」→ 返回 **Phase 6 授权准备**（等人工授权 A–D 条件）。
- 触发越界请求 / 门禁可被配置绕过 → 返回 **D7 硬化**（ADR 0010/0011 补强）。
- 公网复验不稳定 / 假阳性 → 返回 **物证/复验硬化**（`FreshSandboxVerifier` 调参，不改出口架构）。
- Post-A17 三项 `RESERVED` 发现需纳入基线 → 先按 `POST_A17_HARDENING_STATUS.md` §5 Decision Gate
  裁决 Option A/B，再定 Phase 6 是否放行。

---

## 5. Open Decisions (待人工裁决，本文件不代为选择)

```text
[ ] Phase 6 是否授权 (PROCEED / BLOCKED 维持)
    依据：HANDOFF §0.1 授权 A–D 条件是否经人工核验为真。
    现状：`[BLOCKED]`。`configs/local/authorized_canary.json` 不存在；
    示例模板已过期且自注「非真实授权证明」，不构成有效授权证据。
    约束：不得以示例模板/过期记录/未确认网页信息推断授权；不得在授权确认前上线实弹。

[ ] Canary operator (金丝雀操作员)
    谁持有 `--max-tasks 1` 单步发起权？谁执行 `/canary [target]` 触发？
    建议：受限操作员 + 人工终审分离，符合 Human-in-the-Loop。

[ ] Target scope ownership (目标范围所有权)
    `ikuai8.com` 的授权范围（主机/子域、GET/HEAD、起止时间、排除路径、速率、停止条件）
    由谁确权？`scope.py is_valid_for()` 的域后缀判断范围是否与真实授权一致（ADR 0011 复核）？
    警告：不得默认将主域授权扩大为全部子域授权（HANDOFF §0.1 条件 C）。

[ ] Human approval boundary (人工终审边界)
    技术确权 (CONFIRMED) → 赏金资格 (ELIGIBLE) → 人工复核提交 三段的签字门槛与审计记录格式；
    谁有最终提交签字权？审计记录如何落库以满足 Phase 6 退出门槛第 4 条？
```

---

## 6. Decision Recommendation (供参考，非强制)

- **若三项 `RESERVED` 发现与 D7 硬化已获人工接受** → 倾向 **Option A**（将 reporting hardening
  纳入 Phase 5 exit criteria），再推进 Phase 6 授权准备。
- **若需维持 A0–A17/D7 封板基线不变** → 倾向 **Option B**（保持冻结，硬化为未提交态，
  主线按 HANDOFF §4 推进 Phase 6，状态维持 `[BLOCKED]` 等人工授权）。
- 无论 A/B，**Phase 6 实弹放行均不绕开 §5 授权 A–D 条件与人工终审**。

---

### 本决策件纪律核对
- ✅ 仅新增 `docs/ai/PHASE6-CANARY-READINESS.md`，未修改 `python/packages/core/**`、
  `python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 不执行代码重构；不新增 Atomic Task 编号（沿用 Finding 1/2/3 命名）。
- ✅ 不访问网络（纯文档生成，依据已落地 ADR/代码/回归证据）。
- ✅ 不自行选择 Decision Gate；Option A/B 与 §5 四项开放决策留待人工裁决。

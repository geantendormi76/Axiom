# Canary Execution Lifecycle Contract

> **Document Status**: `CONTRACT-DEFINITION / READ-ONLY`
> **Generated**: 2026-10-11 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Predecessors**（Phase 6 Canary 契约链）:
> - `docs/ai/PHASE6-CANARY-READINESS.md` (Phase 6 准入 / 退出 / 开放决策)
> - `docs/ai/CANARY-AUTHORIZATION-CONTRACT.md` (Authorization Artifact + 边界 + 缺失授权 BLOCKED)
> - `docs/ai/CANARY-GATE-VERIFICATION-CONTRACT.md` (四阶段 Gate 链 + Fail-Closed + 反向用例)
> - `docs/ai/CANARY-AUDIT-RECORD-CONTRACT.md` (Decision Record Schema + Append-only + 人工边界)
> **Constraint**: 本文档**仅定义执行生命周期契约**，**不生成授权文件**、**不执行 Canary**、**不访问网络**、
> **不自动批准**、**不修改任何生产代码 / 测试 / ADR**、**不新增 Atomic Task 编号**。

---

## 0. Authority Source (本契约依据)

```text
优先级 1  物理代码与测试证据（ADR 0007/0008/0009/0010/0011 强制执行点）
优先级 2  ADR Register：
          - 0007 Live Canary Boundary（双轨分立 / 七个一 / 只读优先 / 公网保鲜 / 法律否决）
          - 0008 Authorization Effectiveness Window（有效期闭区间）
          - 0009 Read-Only Canary Method Policy（GET/HEAD 硬上限）
          - 0010 Engagement-Type Whitelist Fail-Closed（仅 {READ_ONLY_CANARY}）
          - 0011 Host Scope Exact-Match（精确匹配 + authorized_subdomains 显式清单）
优先级 3  已认证阶段退出证据（A0–A17 封板；47 项核心联合回归）
优先级 4  CANARY-AUDIT-RECORD-CONTRACT.md（每次判定 Append-only 落盘）
优先级 5  CANARY-GATE-VERIFICATION-CONTRACT.md（Gate Chain + Fail-Closed）
优先级 6  CANARY-AUTHORIZATION-CONTRACT.md（Human approve / Axiom validate / Pi request）
```

> 核心命题：Canary 执行是**有状态、可中断、不可回退**的生命周期；状态机受 Gate 链约束、
> 审计记录追加、人工边界守卫，任一异常路径必须 Fail-Closed 并落盘最终证据包。

---

## 1. Canary State Machine (状态机)

```text
                  request(/canary [target])
                      │ Pi · 方向性请求（非授权）
                      ▼
              ┌───────────────┐
        ┌────►│   REQUESTED   │  请求已生成（待授权）
        │     └───────┬───────┘
        │             │ Artifact 存在且 canonical
        │             ▼
        │     ┌───────────────┐
        │     │   AUTHORIZED  │  显式授权记录存在（Human approve）
        │     └───────┬───────┘
        │             │ Gate Chain 四因子全真
        │             ▼
        │     ┌───────────────┐
        │     │   VALIDATED   │  Scope/RoE/Verifier 三重验证通过
        │     └───────┬───────┘
        │             │ 进入执行窗口（--max-tasks 1 / Rate ≤ 1 req/s）
        │             ▼
        │     ┌───────────────┐
   自动停止 │     │     RUNNING │  已授权范围内执行（只读）
   /停止信号◄─┴───────┬───────┘
   │                │ 正常结束 / 触发停止 / 异常
   │        ┌───────┴───────────────────────────┐
   │        │                                     │
   │        ▼                                     ▼
   │  ┌───────────────┐                   ┌───────────────┐
   │  │   STOPPED     │                   │   COMPLETED   │
   │  │  主动/自动停止 │                   │  正常完成执行  │
   │  └───────┬───────┘                   └───────┬───────┘
   │          │ 追加最终证据包                       │ 追加最终证据包
   │          ▼                                     ▼
   │  ┌───────────────────────────────────────────────────┐
   │  │            FINAL EVIDENCE PACKAGE                   │
   │  │  authorization_reference · audit_record ·           │
   │  │  verification_result · scope_snapshot               │
   │  └───────────────────────────────────────────────────┘
   │
   │  异常路径
   ▼
┌───────────────┐
│    FAILED     │  执行失败 / 越界 / 门禁拦截 / 验证器不可用
└───────┬───────┘
        │ 追加最终证据包（verification_result = BLOCK/ERROR）
        ▼
   （同 FINAL EVIDENCE PACKAGE）
```

### 状态语义
| 状态 | 语义 | 触发 |
|---|---|---|
| `REQUESTED` | 请求已生成，待授权 | Pi 发起 `/canary [target]` |
| `AUTHORIZED` | 显式授权记录存在且 canonical | Human approve + Artifact 落盘 |
| `VALIDATED` | 三重验证通过 | Gate Chain 四因子全真 |
| `RUNNING` | 已授权范围内只读执行 | 进入执行窗口 |
| `STOPPED` | 主动/自动停止 | 人工停止信号 or 自动停止条件 |
| `COMPLETED` | 正常完成执行 | 执行窗口耗尽且无异常 |
| `FAILED` | 执行失败 / 越界 / 拦截 | 任一因子失效或异常 |

---

## 2. State Transition Rules (状态转移规则)

### 2.1 允许进入下一状态（Forward）
```text
REQUESTED  ──ArtifactValid──►  AUTHORIZED        # 显式授权记录存在（ADR 0010/0008）
AUTHORIZED ──GateChain4True──►  VALIDATED         # Scope/RoE/Verifier 三重验证全真（ADR 0011）
VALIDATED  ──执行窗口进入──────►  RUNNING          # --max-tasks 1 / Rate ≤ 1 req/s
RUNNING    ──正常结束──────────►  COMPLETED        # 执行窗口耗尽且无异常
RUNNING    ──停止信号/条件──────►  STOPPED          # 人工或自动停止
RUNNING    ──任一因子失效────────►  FAILED           # 越界 / 拦截 / 验证器不可用
```

### 2.2 必须终止（Terminal — 进入 Final Evidence Package）
```text
STOPPED    ──追加最终证据包──────►  TERMINAL
COMPLETED  ──追加最终证据包──────►  TERMINAL
FAILED     ──追加最终证据包──────►  TERMINAL
```
- 三个终态均**必须**关联 §5 Final Evidence Package，随后审计链封存。

### 2.3 不可回退（No Rollback）
```text
AUTHORIZED ⇏ REQUESTED        # 一旦授权，不退回请求
VALIDATED ⇏ AUTHORIZED        # 一旦验证通过，不退回授权
RUNNING ⇏ VALIDATED           # 一旦执行，不退回验证（证据已采集）
STOPPED ⇏ RUNNING             # 停止后不自动恢复执行（需重新 Gate）
FAILED  ⇏ RUNNING             # 失败后不自动重试（需人工裁决重放）
```
- **理由**：符合 ADR 0007 单变量突破 + 公网保鲜原则；回退可能绕过已落盘审计记录，违反 Append-only（CANARY-AUDIT-RECORD-CONTRACT §4）。
- **例外**：`RUNNING → STOPPED → （人工裁决）→ 新 REQUESTED` 允许**重新发起**，但新请求走完整 Gate Chain，非原状态回退。

### 2.4 转移不变量
```text
任何 Forward 转移前必须 GateChain4True（否则转入 FAILED）
任何 Terminal 转移必须 Append-only 追加最终证据包
任何转移都不得改写已落盘 Audit Record（append-only 不可变）
```

---

## 3. Safety Stop Contract (安全停止契约)

### 3.1 谁可以停止（Who may stop）
```text
[ ] Human（最终授权方）—— 任意时刻下发停止信号
[ ] Axiom（执行层）—— 触发自动停止条件时
[ ] RoEEnforcementGate —— 检测到越界时硬拦截并停止
[ ] run_targeted_audit.py —— --max-tasks 1 边界 + Rate 超限停止
```

### 3.2 什么条件自动停止（Auto-stop conditions）
```text
[ ] 请求速率 > 1 req/s（防 DoS / 风暴，ADR 0007 准则）
[ ] 单步任务 --max-tasks 边界到达（默认 1）
[ ] 检测到越界请求（主机未精确匹配 / 子域未授权 / 命中 excluded_paths）
[ ] 门禁拦截（Fail-Closed：非白名单 engagement_type / 方法越界 / 有效期外）
[ ] 验证器不可用（FreshSandboxVerifier 重放失败 / 独立验证身份未隔离）
[ ] 网络 / 进程异常（单次偶发 200 不视为成功，拒绝假阳性继续）
```

### 3.3 停止后如何记录（Post-stop recording）
```text
[ ] 状态置 STOPPED（或按失效原因置 FAILED）
[ ] Append-only 追加 Audit Record：decision=BLOCK/STOP，reason 点名停止因子
[ ] 关联最终证据包（§5）：authorization_reference / audit_record / verification_result / scope_snapshot
[ ] 不自动恢复执行；不改写已落盘记录；不旁路门禁
[ ] 落盘 execution.jsonl + audit_checkpoint.json（原子检查点）
```

---

## 4. Execution Boundary (执行边界)

### 允许（Allowed）
```text
[ ] 已授权范围内：target_domain 精确匹配 ∧ included_subdomains ⊆ authorized_subdomains（ADR 0011）
[ ] 已批准方法：allowed_methods ⊆ {GET, HEAD}（ADR 0009）
[ ] 已验证目标：Gate Chain 四因子全真 ∧ 新鲜会话复验就绪（ADR 0007 准则 4）
```

### 禁止（Forbidden）
```text
[ ] 自动扩大范围：运行时范围不得超出授权记录（取交集，只能收紧不能扩大）
[ ] 自动增加目标：不得跨端点 / 新增未授权主机 / 子域
[ ] 自动提交 bounty：系统仅固化证据与准备草稿，非自动化提交机器人（ADR 0007 + Human-in-the-Loop）
[ ] 跨切片广谱扫描：严禁全自动、并发 Fuzzing 倾陷生产目标（ADR 0007 准则 2）
[ ] 破坏性动词：DELETE / 修改密码 / 清库 / 注销 默认一票否决（ADR 0009）
[ ] 绕过验证：拒绝自我复核、拒绝公共首页 200 回退（ADR 0007 准则 4）
```

---

## 5. Final Evidence Package (最终证据包)

**每个终态（STOPPED / COMPLETED / FAILED）结束时必须关联**以下四项：

```jsonc
{
  "authorization_reference": "<批准引用 / 授权单号>",   // Human approve 的批准引用
  "audit_record": "<append-only Audit Record id>",      // 本次执行全部 Gate 判定的追加链
  "verification_result": {
    "fresh_replay":       true,                          // FreshSandboxVerifier 全新会话复现
    "independent_verifier": "<originator != verifier>",  // 独立复核签署者
    "promotion_edge":     "single",                      // PromotionGate 唯一晋级边
    "verdict":            "CONFIRMED | BLOCK | ERROR"    // 终局裁决
  },
  "scope_snapshot": {
    "target_domain":      "ikuai8.com",
    "authorized_subdomains": [],
    "included_subdomains": [],
    "excluded_paths":     ["/logout", "/pay", "/admin"],
    "allowed_methods":    ["GET", "HEAD"],
    "engagement_type":    "READ_ONLY_CANARY"
  }
}
```

### 最终证据包不变量
```text
TERMINAL ⇒ authorization_reference ∧ audit_record ∧ verification_result ∧ scope_snapshot 全存在
COMPLETED ⇒ verification_result.verdict ∈ {CONFIRMED}
FAILED    ⇒ verification_result.verdict ∈ {BLOCK, ERROR} 且 reason 可追溯
STOPPED   ⇒ verification_result.verdict ∈ {BLOCK, ERROR}（按停止原因）
```

---

### 本契约纪律核对
- ✅ 仅新增 `docs/ai/CANARY-EXECUTION-LIFECYCLE-CONTRACT.md`。
- ✅ 未修改 `python/packages/core/**`、`python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 未创建 `configs/local/authorized_canary.json`（仅定义契约形状，不生成授权）。
- ✅ 不执行 Canary；不访问真实目标；不访问网络；不自动批准授权。
- ✅ 不执行代码重构；不新增 Atomic Task 编号。

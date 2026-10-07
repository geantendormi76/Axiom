## 我的核心判断

**对。aimy 的主要价值应当定位为 Axiom 的“攻击能力/研究知识补充层”，而不是第二个扫描器，更不是第二个网络执行框架。**

更准确地说：

```text
aimy
≈ 攻击知识 + payload 语料 + detector 思路 + operator 经验
```

而：

```text
Axiom
≈ 授权 + Scope/RoE + 物理执行 + 原始证据 + Oracle + 独立复验 + 晋级
```

所以我们最终不应该做：

```text
Axiom + aimy
= 两个扫描器拼起来
```

而应该做：

```text
                 Pi Agent
                    ↓
             Research Planning
                    ↓
        ┌────────────────────────┐
        │ Axiom Research Capability │
        │                          │
        │  aimy-derived Knowledge  │
        │  aimy-derived Operators  │
        │          ↓               │
        │  Axiom Typed Actions     │
        └────────────────────────┘
                    ↓
             Capability Gate
                    ↓
                 RoE
                    ↓
          HttpTransport / Curl
                    ↓
             Raw Evidence
                    ↓
                Oracle
                    ↓
           Fresh Verification
                    ↓
        Independent Verification
                    ↓
             PromotionGate
```

**aimy 提供“大脑里的攻击知识”；Axiom 决定“什么可以真的发出去”。**

---

# 1. “增加攻击面”要重新定义

这个词容易误导。

### 不应该增加的是：

```text
网络出口
并发能力
目标自主发现
目标范围扩张
破坏性能力
OOB socket
浏览器网络
weaponization
auto-pwn
```

这些增加的是 **Axiom 的物理攻击面**。

而我们恰恰要避免。

---

### 应该增加的是：

```text
漏洞类别覆盖
攻击假设覆盖
payload 变体覆盖
协议语义变异
拒绝响应解释
参数攻击策略
检测知识
研究 operator
```

这属于：

> **Research Attack Surface / Hypothesis Space**

也就是：

```text
“我们会考虑哪些可能的漏洞？”
```

而不是：

```text
“我们可以对目标发送多少种危险请求？”
```

---

# 2. 所以 aimy 在 Axiom 里面最好扮演 3 个角色

我建议严格分成：

## A. Payload Knowledge

这是 **最适合第一批进入 Axiom 的东西**。

例如：

```text
SQLi payload corpus
XSS marker corpus
path normalization variants
WAF bypass patterns
header trust variants
JWT algorithm patterns
```

这些本身都是：

```text
静态知识
```

没有网络副作用。

所以可以成为：

```text
PayloadKnowledge
```

例如：

```text
PayloadKnowledge
    ↓
TransformationFamilyRegistry
    ↓
TransformationVariant
```

这个方向与你们之前 aimy 考古报告里的第一优先级基本一致。

---

# 3. B. Typed Operators

这是第二层。

aimy 里面很多 detector 的真正价值不是“requests 发 HTTP”，而是它里面隐藏的**攻击变异逻辑**。

比如：

```text
SQLi
  error-based
  boolean-based
  time-based
  union-based

WAF
  encoding mutation
  delimiter mutation
  case mutation
  path mutation

JWT
  algorithm variants
  claim manipulation concepts

IDOR
  principal differential
```

这些可以转成：

```text
Typed Operator
```

例如概念上：

```text
EndpointIR
+
ResearchProfile
+
TransformationVariant
        ↓
ToolRequest
```

而不是：

```text
aimy detector
→ requests.get(...)
```

---

# 4. C. Detector Logic

这是第三层，也是最需要控制的。

aimy 中的：

```text
“看到这个响应 → 我认为可能是 SQLi”
```

不能直接搬进 Axiom。

因为 Axiom 的原则是：

```text
Detector
≈ hypothesis generator
```

而：

```text
Oracle
≈ truth judge
```

也就是说：

```text
aimy:
“这很像 SQLi”

Axiom:
“这个假设值得验证”

         ↓

真实请求

         ↓

Raw Bytes

         ↓

Invariant / Semantic Oracle

         ↓

Candidate

         ↓

Fresh Verification

         ↓

CONFIRMED
```

所以 aimy 的 detector **最多产生候选假设，不拥有技术真值。**

这一点必须永久锁死。

---

# 5. 我建议采用“四层吸收模型”

这是我认为目前最适合 Axiom 的长期结构：

```text
Layer 0
Aimy Source Archaeology
        ↓
Layer 1
Knowledge
        ↓
Layer 2
Typed Operators
        ↓
Layer 3
Axiom Planner / Oracle Integration
```

而 aimy 永远不能进入：

```text
Physical Execution
```

因为物理执行权只能属于：

```text
Axiom Tool Gateway
```

---

# 6. 第一批应该吸收什么？

我不会从 SQLi detector 开始。

第一批应该做：

### P0 — 静态知识

```text
PayloadKnowledge
```

原因非常简单：

它：

```text
无网络
无状态副作用
无并发
无认证
无 OOB
无浏览器
无 weaponization
```

最安全。

而且可以直接测试：

```text
输入
→ payload family
→ deterministic variants
```

---

# 7. 第二批再做 SQLi

SQLi 应该拆成：

```text
SQLiKnowledge
    ↓
SqlInjectionOperator
    ↓
TransformationVariant
```

而不是：

```text
aimy sql_injection.py
```

整个文件搬过来。

例如：

```text
SQLiKnowledge
├─ error patterns
├─ boolean payloads
├─ time-based templates
├─ union patterns
└─ DBMS hints
```

然后：

```text
SqlInjectionOperator
```

只负责：

```text
EndpointIR
→ candidate request variants
```

最终：

```text
HttpTransport
```

来执行。

---

# 8. IDOR/BOLA 甚至不一定需要“移植”

这个很重要。

我们已经看到 Axiom 有：

```text
IdorCompareOperator
principal model
```

所以 aimy 的双 Session 思路不能直接复制。

应该是：

```text
aimy dual-session idea
        ↓
提炼出 principal differential concept
        ↓
Axiom Principal / Identity
        ↓
Idor Oracle
```

也就是说：

> **吸收思想，不吸收实现。**

---

# 9. SSRF 要更加谨慎

aimy SSRF 最大问题不是 detector，而是：

```text
OOB Listener
socket
metadata access
weaponization
```

这些东西直接与 Axiom 当前：

```text
single physical execution path
```

冲突。

所以 SSRF 将来应该设计为：

```text
SSRF Candidate Operator
        ↓
signed callback hypothesis
        ↓
Axiom-controlled evidence mechanism
```

而不是：

```text
aimy socket listener
```

**甚至很可能要重新设计整个 SSRF 验证模型。**

---

# 10. Race / TOCTOU 不应该现在移植

这一类是最危险的架构冲突。

aimy 的：

```text
ThreadPoolExecutor
```

与 Axiom 的：

```text
single serialized physical tool path
```

天然冲突。

所以 Race 不应该“移植”。

应该未来单独定义：

```text
Controlled Fan-Out Contract
```

例如：

```text
Concurrency Capability
        ↓
专门的安全门禁
        ↓
bounded request set
        ↓
canonical evidence
```

否则就会重新创造第二个 transport。

---

# 11. 所以我建议最终形成这样的 Axiom 架构

```text
                    Aimy Knowledge
                         │
          ┌──────────────┼──────────────┐
          ↓              ↓              ↓
     Payload DB      Attack Rules    Detector Hints
          │              │              │
          └──────────────┼──────────────┘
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
                   Raw Evidence
                         ↓
                     Oracle
                         ↓
                   Candidate
                         ↓
                 FreshVerifier
                         ↓
              IndependentVerifier
                         ↓
                 PromotionGate
                         ↓
             BountyEligibilityGate
```

这就很干净。

---

# 12. aimy 的东西要分成“吸收 / 改写 / 拒绝”

我建议以后任何 aimy 代码进 Axiom 前都先过这个矩阵：

| aimy 能力                    | Axiom 处理                        |
| -------------------------- | ------------------------------- |
| Payload corpus             | **直接吸收为静态知识**                   |
| Regex/signature            | **吸收，作为 Oracle 辅助证据**           |
| Detection heuristic        | **改写成 Hypothesis/Operator**     |
| Parameter mutation         | **改写为 Transformation**          |
| IDOR dual-principal 思路     | **映射到 Axiom Identity/Oracle**   |
| SQLi logic                 | **拆知识与 Operator**               |
| WAF bypass corpus          | **吸收为 TransformationKnowledge** |
| requests.Session           | **拒绝移植**                        |
| ThreadPoolExecutor         | **拒绝直接移植**                      |
| socket OOB                 | **拒绝直接移植**                      |
| Playwright                 | **拒绝作为第二网络执行器**                 |
| weaponization              | **拒绝进入默认研究路径**                  |
| auto_pwn                   | **拒绝**                          |
| target discovery/autoscope | **拒绝**                          |
| confidence → Finding       | **拒绝**                          |

---

# 13. 现在最关键的是时机

我们当前还没有走到真正的 aimy integration phase。

因为当前：

```text
D6
授权 Fail-Closed            ✅
授权输入                    ✅
只读 DELETE                 ✅
D6 Regression               ✅ 11/11

Destructive Self-Grant      🔴
```

所以现在：

> **aimy 可以研究，不可以接入生产执行链。**

我们已经完成了 aimy archaeology，这已经足够作为 future backlog。

接下来应该先完成：

```text
Destructive Authorization
        ↓
D6 Regression
        ↓
Full Monorepo Regression
        ↓
Live Canary Entry Gate
```

然后再开：

```text
Phase X — Aimy Capability Intake
```

---

# 14. 我会把 Aimy Integration Phase 定义成 5 个小阶段

而不是一次“大移植”。

### A0 — Inventory

建立：

```text
aimy capability
→ source file
→ algorithm
→ safety classification
→ Axiom destination
```

不写代码。

### A1 — Knowledge

第一批：

```text
PayloadKnowledge
```

只做：

```text
static data
+
unit tests
```

完全 Offline。

### A2 — Operators

再做：

```text
Typed Operator
→ TransformationVariant
```

仍然不接公网。

### A3 — Oracle

把 aimy 的：

```text
detector heuristics
```

变成：

```text
hypothesis evidence
```

而不是：

```text
vulnerability truth
```

### A4 — Fixture Vertical Slice

最后才：

```text
aimy-derived operator
→ Axiom Gateway
→ LocalFixtureServer
→ Evidence
→ Oracle
→ FreshVerifier
```

通过完整本地闭环以后，才有资格考虑 Track B。

---

# 15. 这会让 Axiom 最终形成一种很强的能力

不是：

> “Axiom 有 100 个 scanner。”

而是：

> **“Axiom 有越来越大的攻击知识库，但始终只有一个可信的物理执行器、一个证据真值系统和一套授权边界。”**

这实际上比“把 aimy 整个搬进来”高级很多。

最终：

```text
知识越来越丰富
        ↓
攻击假设越来越广
        ↓
Operator 越来越多
        ↓
物理出口仍然只有一个
        ↓
Evidence 仍然只有一个真值链
        ↓
Promotion 仍然只有一个出口
```

这正是我们希望 Axiom 成为的形态。

---

## 所以我的最终定位

**aimy 不是 Axiom 的“第二扫描器”。**

它应该成为：

> **Axiom 的 Attack Knowledge / Detection Capability Supplier（攻击知识与检测能力供应源）。**

而 Axiom 保留：

> **Authorization + Execution + Evidence + Oracle + Verification + Promotion 的最终控制权。**

这样既可以大幅扩大漏洞类型和攻击变体覆盖，又不会把 aimy 里最危险的 `requests / socket / concurrency / browser / weaponization` 重新带回 Axiom。

至于当前下一步，**仍然不是开始移植 aimy**。当前唯一主线还是解决 `allow_destructive=true` 的可信授权来源问题；完成后再进入 Aimy Intake Phase。


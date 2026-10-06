## 1. 物理事实与当前金丝雀流水线审计

通过对物理源码与基准测试的对账，证实以下关键工程事实：

1. **确定性测试桩与端到端闭环能力已完全证实（轨道 A）**：
   - `[事实] (Fact)` `test_benchmark_track_a_e2e.py` 在无任何 Mock 侵入的条件下，基于标准库 `LocalFixtureServer` 物理端口，完整打通了：
     $$\text{Skill 动态匹配} \longrightarrow \text{图谱初始化} \longrightarrow \text{香农规划} \longrightarrow \text{双盲独立复验} \longrightarrow \text{图谱记忆更新} \longrightarrow \text{两权分立门禁} \longrightarrow \text{7 大交付物原子落盘}$$
   - `[事实] (Fact)` 这证明系统已具备纯离线、零外部副作用、100% 确定性的全生命周期验收能力。

2. **生产级主控脚本已具备断点自愈与硬化约束**：
   - `[事实] (Fact)` `run_targeted_audit.py` 严格遵循纯函数状态机构架，执行任务前通过 `compute_plan_digest` 锁定计划防漂移哈希；
   - `[事实] (Fact)` 逐任务实时执行 `fsync` 写入 `execution.jsonl`，并通过 `AuditCheckpoint.save_atomic()` 原子固化断点；
   - `[事实] (Fact)` 单次运行严格支持 `--max-tasks` 边界控制（默认为 `1`），从物理层面杜绝了无节制并发扫描与网络风暴。

3. **交战规则与多主体身份矩阵的物理拦截能力**：
   - `[事实] (Fact)` `RoEEnforcementGate` 实现了基于点号边界的域名作用域断言、动词白名单与排除路径通配符过滤；
   - `[事实] (Fact)` `IdentityMatrix` 实现了基于对象引用与租户上下文字段的差分断言（`assert_tenant_isolation`），能够精准区分越权击穿与合法同构响应，彻底消灭基于文本相似度的误报。

---

## 2. 对齐 Pi Agent 官方规范与平台交战准则

严格对照 Pi 官方《Agent Skills Specification》（`技能.md`）及安全平台合规交战准则：

1. **对齐 Pi Agent 人机协同终审防线 (Human-in-the-Loop)**：
   - `[事实] (Fact)` 补天等平台官方明确规定：AI 可辅助信息收集与初步分析，但最终报告必须经人工验证确认后方可提交；
   - `[决定] (Decision)`：Axiom 的金丝雀流水线**定位为“证据固化与草稿准备机架”，绝对不是“自动化提交机器人”**；
   - Pi Agent 负责向人类操作员呈现由 Axiom Core 投影出的 `BOUNTY-SUBMISSION.md` 草稿及复现命令，**必须经由人工安全研究员在终端或平台界面完成物理复现核验并手动提交**。

2. **对齐 Pi 模板与受限命令规范**：
   - 操作员在 Pi CLI 中可通过提示词模板或命令指令（如 `/canary [target]`）发起审计任务；
   - Pi 向 Axiom 派发的指令严格受制于 `--max-tasks 1` 的单步金丝雀原则，严禁一次性向生产目标倾倒大规模扫描任务。

---

## 3. D7 核心技术决算：真实授权目标金丝雀五大定海神针

为确保 Axiom 在进入实战环境时既能实证其物理发现能力，又绝对不触犯网络安全法律与交战规则底线，**正式确立 D7 金丝雀验证的“五大定海神针”**：

### 准则 1：双轨分立绝对原则 (Two-Track Separation Principle - P12)
- **轨道 A (Track A - 本地确定性测试桩)**：
  - 承载：CI/CD 自动化测试、契约回归、算法基准测试、故障注入复现；
  - 环境：基于 `LocalFixtureServer`，100% 离线，无网络副作用。
- **轨道 B (Track B - 真实授权金丝雀目标)**：
  - 承载：验证真实 DNS/L7 网络连通性、验证真实反向代理/WAF 拓扑、证明 RoE 门禁在公网生效、证明双盲复验在公网真实有效；
  - 环境：合法授权目标（如 `ikuai8.com`）。
- `[决定] (Decision)`：**轨道 A 通过绝不代表轨道 B 具备发现能力，两者永久分离，严禁混为一谈**。

### 准则 2：垂直金丝雀切片规范 (Vertical Canary Slice - "七个一"铁律)
在真实授权目标（轨道 B）上运行时，每次动作必须且只能是一个极小、完备、可控的单一切片：
```text
1 个授权目标 (Target Domain: ikuai8.com)
  ↓
1 份法定交战规则 (ResearchScope: 明确白名单与排除路径)
  ↓
1 组主体身份画像 (AuthPrincipal / IdentityMatrix: 低权限或匿名主体)
  ↓
1 个目标假说族 (如 H-AUTH-1 或 H-IDOR-1)
  ↓
1 个匹配技能剧本 (如 api-authorization-bola)
  ↓
1 个受限单步任务 (--max-tasks 1, Rate Limit <= 1 req/s)
  ↓
1 份人工终审草稿 (BountySubmissionPackage ➔ 人工审核)
```
- `[决定] (Decision)`：**严禁在生产或外网目标执行跨端点、全自动化的广谱爬虫与并发 Fuzzing**。

### 准则 3：只读优先与破坏性硬拦截 (Read-Only Priority & Destructive Block)
- `[决定] (Decision)`：
  - 外部金丝雀验证默认**只读优先 (Read-Only First)**，仅允许 `GET` / `HEAD` 或只读探针；
  - 任何破坏性动词（`DELETE`、修改密码、清库、注销账号）如果未在明确的测试环境中获得二级人工书面许可，RoE 门禁直接一票否决；
  - 必须将涉及注销 (`/logout`)、计费 (`/pay`)、核心权限变更的路由强制纳入 `ResearchScope.excluded_paths`。

### 准则 4：独立复验公网保鲜断言 (Freshness on Live Target)
- `[决定] (Decision)`：
  - 在外网目标上初探命中后，`FreshSandboxVerifier` 必须使用全新的网络请求会话执行 PoC 重放；
  - 只有在全新会话中依然稳定复现（且满足业务特征标记匹配），才准进入 `PromotionGate`，彻底消除瞬态网络波动或单次偶发 200 造成的假阳性误报。

### 准则 5：法律与平台规范一票否决制 (Legal & Compliance Veto)
- `[决定] (Decision)`：
  - 未签署法定授权协议或未明确划定 SRC 测试范围的目标，严禁配置为 `target_domain`；
  - 凡命中第三方外链、CDN 公共节点或非标资产，网关层必须在前置直接抛出 `OutOfScopeError` 终止执行。

---

## 4. D7 规范全景判定矩阵 (Canonical Canary Decision Table)

| 金丝雀要素 (Canary Element) | 轨道 A 规格 (Track A: Deterministic Fixture) | 轨道 B 规格 (Track B: Authorized Live Target) | 强制执行组件 (Enforcing Component) | 安全防线与断言 (Safety Assertions) | 产出物标准 (Deliverable Standard) |
|---|---|---|---|---|---|
| **网络出口** | 本地回环 `127.0.0.1` 动态随机高位端口 | 公网合法授权域名（如 `ikuai8.com`） | `CurlToolAdapter` | 强制 TLS 验证，`-K` 凭据隔离，严禁明文命令行 | 原始二进制 `raw_bytes` + 内容哈希 |
| **交战范围 (RoE)** | 宽容本地端口白名单 | 严格主机名后缀匹配，强制配置 `excluded_paths` | `RoEEnforcementGate` | 触网前一毫秒硬拦截，越界抛出 `OutOfScopeError` | 零越界物理出网记录 |
| **发包速率与预算** | 本地并发/单线程瞬间完成，`max_budget=1` | 严格限速 $\le 1$ req/s，并发度为 1，`max_tasks=1` | `run_targeted_audit.py` | 严防产生生产拒绝服务 (DoS) 或风暴 | 实时落盘 `execution.jsonl` |
| **身份与凭据** | 本地构造的 Dummy Token / 测试指纹 | 真实注册的低权限测试账号，严防提权越界 | `IdentityMatrix` | 凭据绝对不进 `argv`，`SecretHandle` 脱敏审计 | 多主体差分物证记录 |
| **漏洞确权流程** | 模拟 200 击穿 ➔ 双盲复验 ➔ 技术晋级 | 真实网络单变量突破 ➔ 双盲纯净重放 ➔ 技术晋级 | `FreshSandboxVerifier` + `PromotionGate` | 拒绝公共首页 200 回退，拒绝自我复核 | 7 项断言达标的 `FindingRecord` |
| **交付物与提交** | 自动化生成 7 大交付物至 `tmpdir` 用于断言 | 生成 `artifacts/...` 目录交付包供人工审查 | `ReportProjector` | **绝对禁止全自动提交**；必须人工终审签字 | `BOUNTY-SUBMISSION.md` 草稿 |



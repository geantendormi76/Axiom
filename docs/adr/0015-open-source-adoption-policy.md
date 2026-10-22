# ADR 0015 — 开源资产采用规则（借数据与设计，不建第二出口）

- **状态**：ENFORCED（流程规则；配套 `docs/research/2026-10-REFACTOR-ROADMAP.md` 与 `third_party/README.md`）
- **关联**：ADR 0005（单一物理出口）、ADR 0012（原生 recon/派发）、ADR 0013（提交包）
- **日期**：2026-10-20

## 1. 背景

检测能力不足的根因不是"算法不够新"，而是：
资产面窄、检查项少、几乎没有借用社区已沉淀的模板/词表/靶场。
但直接把 nuclei/ffuf/dalfox 等二进制接进来，会让每次请求绕过 `RoEEnforcementGate`，
击穿单一出口与证据链。因此需要一条**可执行的采用边界**，而不是"能跑就行"。

## 2. 决策：四层采用模型

| 层 | 判定 | 允许 | 禁止 |
|---|---|---|---|
| **A 离线生产者** | 不对目标发 HTTP | DNS 枚举、第三方归档、本地 JS/源码解析；产物作为不可信输入，逐 URL 重新 gated 取一次 | 把其输出直接当证据 |
| **B 数据资产** | 词表 / YAML 模板 / payload / 靶场 | 固定版本 + 许可证声明后原样引入 | 去版权、改后宣称自有 |
| **C 引擎语义** | 必须发 HTTP 才能工作 | 在 Axiom 内用 `HttpTransport` 重实现子集（模板解释器、内容发现、上下文探测） | 接外部二进制作为第二出口 |
| **D 方法论** | 论文/工程经验 | 影响设计与优先级 | 直接搬代码（尤其 GPL） |

## 3. 强制约束

1. **单一出口**：任何采用项不得新增 `subprocess` 直连目标；`g01_static_audit.py` 必须保持 100% PASS。
2. **pin + 声明**：`third_party/<name>/PIN`（repo + tag/commit + LICENSE 原文），根 `THIRD_PARTY_NOTICES.md` 登记。
3. **先基准后生产**：没有本地靶场（Juice Shop / BenchmarkJava / Vulhub）的 recall/precision 数字，
   不允许对生产目标扩大扫描面。
4. **模板/词表也是数据**：模板命中只产生 Candidate，必须经 Fresh 复验才能 CONFIRMED；
   动词不在授权白名单 → 跳过并记录原因（`TEMPLATE_SKIPPED:METHOD`）。
5. **许可证红线**：GPL/AGPL 代码不进入 `axiom/`；只可读文档/论文，或使用其**数据**（在许可允许时）。

## 4. 执行点

| 事项 | 落点 |
|---|---|
| 采用计划与选型 | `docs/research/2026-10-REFACTOR-ROADMAP.md`（Phase 1/2）+ `third_party/README.md` |
| 第三方资产 | `third_party/<name>/`（PIN + LICENSE） |
| 声明 | `THIRD_PARTY_NOTICES.md` |
| 架构合规 | `tools/audit/g01_static_audit.py` |
| 模板解释器约束 | 待实现（仅 http；matcher/extractor 子集；逐请求 RoE） |

## 5. 非目标

- 不做"工具聚合器"（把一堆二进制包一层 CLI）。
- 不引入 LLM 规划器作为 P0；先补资产面与检测面。
- 不自动提交任何平台。

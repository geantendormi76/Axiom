# Repomix 打包说明（给外部 GPT 评审用）

本目录提供两份配置，用于把 Axiom 打包成**单文件上下文**，交给网页版 GPT 做架构评审/重构规划。

| 配置 | 输出 | 规模（2026-10-20 实测） | 用途 |
|---|---|---|---|
| `1_.json` | `tmp/repomix/axiom-core.xml` | **116,781 tokens**（410 KB） | **推荐**：架构 + 约束 + 核心实现，适合 128k 上下文 |
| `2_.json` | `tmp/repomix/axiom-full.xml` | **170,597 tokens**（637 KB） | 深入逐文件改代码；适合 200k 上下文，或分段提问 |

> token 数由 Repomix 以 `o200k_base` 计算。不同模型的实际计费可能略有差异。

---

## 1. 怎么生成

```bash
cd /home/zhz/Axiom

# 推荐包（先给 GPT 这个）
npx --yes repomix -c tools/repomix/1_.json

# 深度源码包（需要文件级补丁时再用）
npx --yes repomix -c tools/repomix/2_.json
```

产物在 `tmp/repomix/`（已被 gitignore，不会入库）。

---

## 2. 1_.json 里有什么

**文档（完整）**

- `HANDOFF.md`、`docs/STATUS.md`
- 关键 ADR：0005（单一出口）、0008（授权窗口）、0009（只读）、0010（授权类型）、
  0011（精确主机）、0012（recon/派发）、0013（提交包）、0014（campaign）、0015（开源采用）、0016（真值链）
- `docs/research/2026-10-REFACTOR-ROADMAP.md`（现行计划）、`PHASE0-D1-D12-PATCH-PLAN.md`、`P0-BENCHMARK-2026-10.md`
- `docs/ai/GPT-PROJECT-BRIEF.md`（同时作为 `instructionFilePath` 置顶）
- `docs/ai/TEST-INVENTORY.md` 在仓库保留，但**不进核心包**（控制 token）

**核心源码（节选）**

- 授权/出口：`brain/scope.py`、`tools/transport.py`、`tools/curl_adapter.py`、
  `tools/capability.py`、`tools/ratelimit.py`、`tools/contracts.py`
- 侦察/编排：`recon/probe.py`、`crawl.py`、`discovery.py`、`download.py`、`tasks.py`、`campaign.py`
- 检测/证据：`oracle/dispatch.py`、`oracle/invariant.py`、`brain/detector_audit.py`
- 复验/门禁：`verifier/fresh_verifier.py`、`candidate_verification.py`、
  `gates/verification.py`、`bounty_eligibility.py`
- 交付：`reporting/models.py`、`projector.py`、`narratives.py`、`findings/models.py`
- AST/审计/脚本：`ast/*`、`audit/checkpoint.py`、`run_targeted_audit.py`、`campaign.py`、`g01`

**代码压缩策略**

- 默认 `compress: true`（保留类/函数签名与文档串，去掉实现细节）；
- 以下文件保留**完整实现**（评审关键路径）：
  `scope.py`、`transport.py`、`curl_adapter.py`、`dispatch.py`、`discovery.py`、`detector_audit.py`。
- 因此 1_ 适合"判断架构与规划"，不适合"逐行改实现"。

**明确排除**

- `configs/local/**`（真实授权/凭据）
- `artifacts/**`、`tmp/**`、`models/**`、`data/**`、`third_party/seclists/**`
- 完整测试代码、payload 目录、`brain/canary_*.py`（仅目录结构）
- `docs/adr/0006`、`docs/adr/0007`（为控制 token 未收录；仓库内保留）
- `docs/补天规则/*.png`（二进制证据，不进上下文包）

`security.enableSecurityCheck = true`，最近一次打包结果：**No suspicious files detected**。

---

## 3. 2_.json 里有什么

- 全部 `python/packages/core/src/axiom/**/*.py`（含 9 族检测器）
- 全部 `python/scripts/*.py`
- `HANDOFF.md`、`README.md`、`docs/ai/*`
- 测试、payload 目录、canary 流水线、历史推理模块**只保留目录结构**
- 核心文件保留完整代码；其余默认压缩

适合：让 GPT 给出**文件级 diff / 新模块接口**。
不适合：128k 上下文的模型（170k 会截断）。

---

## 4. 给网页 GPT 的用法

### 4.1 推荐流程（一次对话）

1. 上传 `tmp/repomix/axiom-core.xml`。
2. 附一句话：
   > 请按 `docs/ai/GPT-PROJECT-BRIEF.md` 第 8 节的要求，输出 P0/P1/P2 重构方案；
   > 严格遵守第 2 节的硬约束；不要建议接入外部扫描器二进制或自动提交。
3. 若 GPT 需要看某个函数实现，让它明确指出文件路径；再从 `2_` 或仓库里单独贴那一段。

### 4.2 上下文不足时（32k/64k）

不要让 GPT"读整个包"。改为：

1. 只上传 `GPT-PROJECT-BRIEF.md` + `HANDOFF.md` + 1–2 个模块（如 `dispatch.py` + `scope.py`）；
2. 一次只问一个问题（例如"如何设计导入桥而不破坏单一出口"）；
3. 用 `docs/ai/TEST-INVENTORY.md` 代替完整测试代码。

---

## 5. 维护约定

- 修改 `1_.json`/`2_.json` 的 `include` 后，必须重新打包并记录新的 token 数；
- 不要把 `configs/local/**`、`.env`、真实 Cookie/Token 加入 include；
- 新增核心模块时，同步更新 `docs/ai/GPT-PROJECT-BRIEF.md` §4/§6；
- 若 1_ 超过 120k tokens，优先删历史文档/非核心脚本，而不是删 `dispatch.py` 等关键实现。

---

## 6. 当前包的关键数字（供 GPT 校准）

- 测试：1586 passed / 0 failed；`g01` 100% PASS
- 授权：3 个精确子域、GET/HEAD、READ_ONLY
- 真实目标：`www` 被边缘 405 拦截（首页同样 405），`yun` SPA 壳，`bbs` 超时
- 实验室：Juice Shop v20.3.0，内容发现 recall 4/4，SQLi 2 探测 CONFIRMED
- 当前产出：真实目标 0 条 CONFIRMED（原因见 brief §7）

# ADR 0012 — 原生探针 / 检测算子派发 / 标记复验接线

- **状态**：ENFORCED（P0 契约测试 `python/tests/test_recon_probe_and_detector_dispatch_contract.py`；
  P1 契约测试 `python/tests/test_recon_crawl_and_ratelimit_contract.py`）
- **关联**：ADR 0005（单一物理出口）、ADR 0009（只读动词硬上限）、ADR 0011（主机精确匹配）
- **日期**：2026-10-20

---

## 1. 背景与缺口

`[SEEN]` 事实（修复前）：

1. **资产发现层完全缺失**：`run_targeted_audit.py` 只接受 `--tasks` / `--source-js`，
   无枚举、无存活确认、无爬取；外部 `subfinder` / `httpx` / `katana` 二进制存在于
   `~/.local/bin`，但仓库内零适配器（`subfinder` 全仓 0 命中，`ToolType.HTTPX/KATANA`
   仅为枚举占位）。
2. **检测算子未接线**：`oracle/detectors/` 有 11 个算子，`research_loop` 只使用
   F1–F9 变换族，没有任何派发路径；算子只被测试引用。
3. **双盲复验通路是死的**：`FreshSandboxVerifier` 构造 `ToolRequest` 时不带
   `skill_context`，物理出口 `CapabilityEnforcementGate` 必然抛
   `ToolCapabilityViolationError`，因此**任何候选都无法被确认为 CONFIRMED**。
   仓库自身 `test_fresh_verifier_contract.py` 因此长期为 RED。
4. **会话参数被静默吞掉**：`HttpTransport.get/post(**kwargs)` 丢弃
   `allow_redirects` / `verify`，算子显式要求的行为静默失效（无报错、无日志）。

## 2. 决策

### D1 — 能力溯源由 canonical 注册表解析，但仍在物理出口强制显式

- 新增 `axiom/tools/capability.py::canonical_capability_context(tool_name)`：
  只读 `.agents/skills/*/SKILL.md` 的 `allowed-tools`，按 `skill_id` 确定性取首；
  无声明返回 `None`，**不生成默认凭据**。
- `CurlToolAdapter` 的门禁语义**不变**：`skill_context is None` 仍然拒绝。
- 溯源归属下沉到**生产执行主体**：`FreshSandboxVerifier`、`JavaScriptDownloader`、
  `ResearchTaskAdapter` 自行解析并随 `ToolRequest` 携带；测试夹具显式注入
  （`python/tests/fixtures/capability_fixture.py`）。
- 理由：拒绝"隐式豁免"（`test_d2` 契约 6 仍成立），同时消除"合法生产调用者无路可走"
  的死锁。

### D2 — 重定向由门面受限实现，逐跳过门禁

- `HttpTransport.request(follow_redirects=False, verify_tls=True, max_redirects=3, **session_kwargs)`。
- `allow_redirects` / `verify` / `cookies` 显式映射；**未知关键字一律 `TypeError`**，
  禁止静默丢弃。
- 改为逐跳手动跟随：每一跳重新走完整 RoE + 能力门禁；跨主机重定向触发
  `OutOfScopeError`，不会像 `curl -L` 那样静默逃逸授权边界。

### D3 — 存活探针用原生实现，不接 ProjectDiscovery httpx

- 新增 `axiom/recon/probe.py` + `python/scripts/recon_probe.py`：
  `hosts.txt -> probe.jsonl / live_hosts.jsonl / probe-summary.json`。
- 只做 `GET /`（只读），**不跟随重定向**（仅记录 `Location` 观测），
  默认 `--delay 1.0` 节流，`request_count` 只统计真正到达 socket 的请求。
- 每主机构造独立 `ResearchScope`（精确主机匹配）；未授权主机记录为 `blocked_reason`，
  物理请求数为 0。
- 不接二进制理由：`httpx` 是独立 HTTP 客户端，会自主跟随跨主机重定向与子资源，
  破坏 ADR 0005 的"唯一物理出口 + 前置门禁"；写 adapter 的成本 ≥ 写原生探针。

### D4 — 检测算子统一派发，预算硬上限

- 新增 `axiom/oracle/dispatch.py`：`DetectorDispatcher.dispatch(endpoint, base_url)`。
- 族群：CORS / XSS / SQLi / SSTI / CMDi / LFI / NoSQLi / SSRF
  （`XXE` / `deserialization` / `JWT` / `sqli_oob` 显式列为 `unwired_families`，
  **不静默当作已测**）。
- 方法白名单、无参数、算子异常、预算耗尽全部记录为 `DetectionSkip(reason)`。
- `BudgetedSession` 在 `max_probes` 用尽后再调用**直接抛异常且不产生物理请求**。
- 算子本体不改：它们仍只产出研究信号，不写 CONFIRMED、不接触 PromotionGate。

### D5 — 检测信号只能经既有复验/晋级链成为 CONFIRMED

- 新增 `axiom/brain/detector_audit.py::DetectorAuditBridge`：
  `DetectionHit -> Candidate -> verify_candidate_poc -> FreshSandboxVerifier ->
  IndependentVerifier -> PromotionGate`。
- v1 **仅 XSS 反射型**具备确定性标记轴（载荷含 HTML 元字符且逐字回显）；
  其余族落 `NEEDS_VALIDATION`，`unresolved_blocker = DETECTOR_EVIDENCE_ONLY: ...`。
- 理由：SQLi/SSTI/CMDi 的判定轴（DB 错误签名 / 求值结果 / 命令输出）需要各自
  独立的标记提取，未接线前**不得**用 `auth_boundary` 之类的不变量"借用"确认。

### D6 — 新增 `response_marker` 不变量

- `SecurityInvariant.expected_markers: Tuple[str, ...] = ()`（增量字段，向后兼容）。
- `InvariantEvaluator` 新增分支：标记逐字出现在 2xx 响应体 → `vulnerable`；
  标记缺失 → `confirmed`（转义生效）；非 2xx → `inconclusive`；
  **未声明标记 → `inconclusive`**（Fail-Closed，不把"无标记"当实锤）。

### D7 — CLI 增量开关，默认行为不变

- `--detectors` / `--detector-families` / `--max-probes`（默认 120）/ `--skip-mutation`。
- 未显式开启时，`run_targeted_audit.py` 的行为与既有契约完全一致（30+ 契约测试不变）。

## 3. 强制执行点

| 组件 | 位置 |
|---|---|
| 能力溯源解析 | `axiom/tools/capability.py` |
| 会话参数映射 + 逐跳门禁 | `axiom/tools/transport.py` |
| 原生探针 | `axiom/recon/probe.py`、`python/scripts/recon_probe.py` |
| 检测派发 + 预算 | `axiom/oracle/dispatch.py` |
| 信号→候选→复验桥 | `axiom/brain/detector_audit.py` |
| 标记不变量 | `axiom/brain/hypothesis.py`、`axiom/oracle/invariant.py` |
| 复验器溯源 | `axiom/verifier/fresh_verifier.py` |

## 4. 不变量

1. 物理出口唯一：所有新增能力都经 `HttpTransport` → `CurlToolAdapter`。
2. 前置门禁不可绕：探针/派发/复验均在 socket 前执行 RoE + 能力校验。
3. 无标记不确认：`response_marker` 缺标记 = `inconclusive`，永不 `vulnerable`。
4. 预算硬上限：超限后 `BudgetedSession` 抛异常且零 egress。
5. 默认关闭：`--detectors` 未开启时行为零变化。

## 5. P1 增量（同一 ADR 续篇）

### E1 — 原生有界爬取（Katana-equivalent）

- `axiom/recon/crawl.py` + `python/scripts/recon_crawl.py`：
  `seeds -> crawl.jsonl / urls.jsonl / javascript.jsonl / crawl-summary.json`。
- 三重硬上限：`max_depth`（默认 2）、`max_requests`（200）、`max_pages`（100）；
  超限即停并置 `budget_exhausted=True`。
- **只 GET、不跟随重定向**：3xx 的 in-scope `Location` 作为新 URL 入队，仍逐跳过门禁。
- 跨主机/越界链接**既不入队也不入资产**，计入 `filtered_out_of_scope`。
- 链接抽取为纯函数 `extract_links()`（去 fragment、丢弃非 HTTP 方案、保序去重）。
- 产物与 `KatanaNormalizer` 视图同构，`javascript.jsonl` 可直接喂下载器。

### E2 — JavaScript 下载 CLI

- `python/scripts/download_javascript.py`：消费 `javascript.jsonl` 或纯 URL 清单。
- 每条 URL 主机必须**精确等于** `--target`（ADR 0011），越界/非法 scheme 全部拒绝并计数；
- TLS 校验恒开启（**不提供** `--insecure` 逃生口）；
- 复用既有 `JavaScriptDownloader`（per-host 目录 / 原子落盘 / SHA-256 / 断点跳过）
  与 `JavaScriptDownloader.save_manifest` 存证清单。

### E3 — 全局出网节流

- `axiom/tools/ratelimit.py`：线程安全 `RateLimiter`，时间源与睡眠函数可注入（测试确定性）；
- 进程级单实例，由 `CurlToolAdapter.execute()` 在**全部门禁通过后、创建临时文件与派生进程之前**
  统一 `wait()` —— 因此探针 / 爬取 / 下载 / 检测算子 / Fresh 复验共享同一限速；
- CLI 暴露 `--rate-limit`（默认 1.0s，`0` 关闭）；被门禁拒绝的请求不占用节流配额。

### E4 — SQLi 标记轴（错误型）

- `DetectionHit.proof_markers` + `response_status`：由**派发器亲自**做基线差分
  （基线值 `1` vs 注入 vector），仅当错误签名「注入有、基线无」时才成立；
- 标记保存响应中的**原始大小写子串**（复验逐字比对，避免规范化造成假阴性）；
- `ProofAxis` 把「注入值」与「判定标记」分离：注入 `'` 载荷，被检的是 DB 错误签名，
  杜绝自证循环；
- `response_marker` 不变量放宽状态类：2xx 与 ≥400 均可判击穿，但 **401/403/3xx 一律
  inconclusive**（拒绝页/WAF 拦截页可能回显原始 URL）；
- `PoCSpecification.expected_status_code` 采用派发器**实测状态码**（错误型 SQLi 的 500
  本身是证据），复验必须复现同一状态码。

### E5 — 全局并发闸门

- `axiom/tools/ratelimit.py::ConcurrencyLimiter`（`BoundedSemaphore` + `active/peak` 观测）；
- 由 `CurlToolAdapter.execute()` 在 `subprocess.run` 前后 `acquire/release`，
  与最小间隔节流共同构成「速率 + 并发」双维约束；
- `configure_global_concurrency(n)` / `--max-concurrency`（`0`=不限制）。

### E6 — 时间型盲注标记轴

- `TransportResponse.latency_ms` 暴露物理往返耗时（来自 `ToolResult`）；
- 派发器实测：基线 `1` vs 注入 vector；要求 `基线 < 1500ms` 且
  `注入 >= max(2500ms, 基线+2000ms)`，复验阈值取 `基线+1500ms`；
- 新不变量 `response_time_floor`：复验耗时达到下限 → `vulnerable`；
  未达 → `confirmed`；401/403/3xx/传输失败 → `inconclusive`；
- 阈值、耗时同时写入 `DetectionHit.proof_min_latency_ms` 与产物。

### E7 — XXE 原始体轴

- `DetectorFamily.XXE` 接线：算子自带 XML/SVG/SOAP 原始体，固定 POST；
  `requires_write_method=True` → GET-only scope 显式跳过
  （`REQUIRES_WRITE_METHOD:POST`），绝不在只读授权下发 POST；
- 标记只认 `/etc/passwd` 的确定性行形态 `root:<x>:0:0:`（不用泛化的 `root:`）；
- PoC 逐字节重放原始体 + `Content-Type`，复验按同一体再发一次。

### E8 — 预算诚实性

- 算子内部耗尽预算时，记 `PROBE_BUDGET_EXHAUSTED_DURING_DETECTOR` 并停止，
  不把"没测完"伪装成"已测且干净"；
- 默认每端点预算由 120 上调至 300（SQLi 算子自身探测较重）。

### E9 — 未接线族的最终判定（带原因，非静默）

| 族 | 原因码 |
|---|---|
| `sqli_oob` | `REQUIRES_CONTROLLED_OOB_LISTENER` |
| `sqli_boolean` | `DETECTOR_EXPOSES_NO_TRUE_FALSE_PAYLOAD_PAIR` |
| `deserialization` | `REQUIRES_SERIALIZED_BODY_AND_SIGNATURE_AXIS` |
| `jwt` | `REQUIRES_CREDENTIAL_MATERIAL` |

## 6. 已知边界（不在本 ADR 解决）

- `subfinder` 仍是**离线生产者**（DNS 被动枚举不进运行时，产物需人工审批后写入授权记录）；
- `sqli_oob` 需要受控 OOB 监听基础设施；
- `XXE` / `deserialization` / `JWT` 需要请求体格式与凭证上下文模型；
- 布尔型 SQLi 仍落 `NEEDS_VALIDATION`（算子不暴露 true/false 载荷对）；
- 平台级 QPS 策略仍需操作者按项目规则设定（工具侧只提供最小间隔 + 并发闸门）；
- 补天 `cid=65526` 收录状态与全子域授权物证仍属人工前置条件，代码不代为实现。

---

## 7. 收尾清理与合规证据（2026-10-20）

本次收尾解决的不是"再加功能"，而是**消除会让主链失真的残留**：

1. **架构违规修复**：11 个检测算子曾 `import requests`（仅用于借用 `Timeout` 哨兵，
   但静态审计将其识别为潜在第二出口）。全部改为本地 `_Timeout` 哨兵；
   `tools/audit/g01_static_audit.py` 由 **FAIL → 100% PASS**。
2. **删除不可运行的历史验证代码**：10 个依赖外部 Aimy 检出的迁移对照测试文件
   （在本机无法收集，导致 `pytest` 直接中断）。
3. **当时的上下文清理**：曾删除 `HANDOFF.md` 旧快照、`tools/repomix/` dump、
   `artifacts/run_01/firmware`（45MB 旧固件数据）、`tmp/*`（一次性脚本/缓存）；
   后续已按新需要重建精简版 `HANDOFF.md` 与 repomix 配置（见 README/STATUS）。
4. **保留**：`artifacts/butian-cid-65526/`（授权与阻断证据）、ADR 0005–0015、
   全部可运行的契约测试、`models/`（gitignored、可选、主链不依赖）。

以下为当时基线；当前基线见 `docs/STATUS.md`：

| 检查 | 结果 |
|---|---|
| `g01_static_audit.py` | 100% PASS（三条断言全绿） |
| `pytest python/tests` | 1504 passed, 0 failed（38 skipped / 5 xpassed） |
| 仓库体积（不含 .git/.venv/models） | 约 6.8 MB |
| CLI 入口 | recon_probe / recon_crawl / download_javascript / run_targeted_audit 全部 `--help` 正常 |

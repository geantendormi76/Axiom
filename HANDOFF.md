# AI Development Handoff Specification

## 0. Handoff Metadata
| Field | Value |
|---|---|
| Document | `HANDOFF.md` |
| Purpose | 跨会话恢复当前 Axiom / Aimy migration engineering state |
| Generated | 2026-10-08 (Asia/Tokyo) |
| Repository | `/home/zhz/Axiom` |
| Pinned Aimy commit | `[FACT] 2f68e36ce6ee7860876dd034574f5dbefcb8c8d0` |
| Aimy version | `[FACT] 3.7.5` |
| Current phase | `[FACT] A4 — Aimy → Axiom core capability migration` |
| Current migration mode | `[DECISION] 批量推进 (Batching)；定向契约测试 (RED -> GREEN)` |

## 1. Project Identity
[FACT] 项目为 Axiom，基于单体多包仓库 (Monorepo) 规范的多语言工程体系（Rust `crates/core` + Python `python/packages/core` + Node.js `node/packages/core`）。定位为面向正式授权安全研究目标的漏洞挖掘与漏洞赏金 (Bug Bounty) 工程平台。
[DECISION] Aimy 不作为 Axiom 的第二扫描器/第二执行器；Aimy 的高价值知识、Skills、Payloads、启发式算法高保真迁移，但 Aimy 的物理执行架构（裸 Socket、多线程、带外监听）坚决不迁移。

## 2. Current Mission
[FACT] A4 阶段：在不破坏 Axiom 规范的授权/执行/物证/真值架构的前提下，高保真迁移 Aimy 中高价值、可复用的研究能力。当前大盘进度已达 **60 / 148 (40.5%)**。

## 3. Current Objective
[FACT] **完成 Batch 22（最后 3 大应用层检测器）的 GREEN 适配修复。**
当前 Batch 22 (`sqli_blind.py`, `xxe_detector.py`, `ssrf_detector.py`) 的 RED 契约测试已成功设立（15 项 ExpectedRed）。但在实施机械适配时，由于残留了 Aimy 原版的 `tools.*` 导入（`ConfidenceVoter`, `settings`, `build_url`），导致测试收集阶段抛出 `ModuleNotFoundError: No module named 'tools'`。

## 4. Next Single Action
**当前唯一下一动作：**
[TODO] 编写原子修复脚本，精准剔除 Batch 22 三个模块中残留的 `from tools...` 导入语句，并重新运行 `uv run pytest -q tests/test_aimy_a4_batch22_*.py`，见证 15 项测试全部转绿 (GREEN)。

## 5. Current Scope
[FACT] 
- `python/packages/core/src/axiom/oracle/detectors/sqli_blind.py`
- `python/packages/core/src/axiom/oracle/detectors/xxe_detector.py`
- `python/packages/core/src/axiom/oracle/detectors/ssrf_detector.py`
- `python/tests/test_aimy_a4_batch22_*.py`

## 6. Out of Scope
[DECISION]
- **Batch 23** (`attack_graph.py`, `orchestrator.py`, `main.py`)：当前严禁触碰，留待 A4 终局收敛。
- **OOB (带外通信) 基础设施**：当前明确标记为 `DEFERRED`，严禁在检测器中实现 `HTTPServer` 或 DNS 监听。
- **全局重构**：严禁修改已绿通的 Batch 18~21 代码。

## 7. Last Known Good State
[FACT]
- **时间**: 2026-10-08
- **最后成功测试命令**: `uv run pytest -q tests/test_aimy_a4_batch18_*.py tests/test_aimy_a4_batch19_*.py tests/test_aimy_a4_batch20_*.py tests/test_aimy_a4_batch21_*.py`
- **测试结果**: `155 passed in 0.35s`
- **已验证行为**: Batch 18~21 共 13 个核心模块的零套接字、失败闭合、单一出网边契约 100% 稳固。

## 8. Completed Work
| Item | Status | Evidence | Files | Notes |
| ---- | ------ | -------- | ----- | ----- |
| Batch 18 (NoSQLi, SSTI, Deser, LFI) | DONE | 112 passed | `nosqli_detector.py` 等 | 纯 HTTP 检测器适配 |
| Batch 19 (CORS, Param, FP Filter, Auth Bypass) | DONE | 18 passed | `cors_scanner.py` 等 | 纯内存逻辑与 403 绕过 |
| Batch 20 (Version, IDOR, CMS) | DONE | 15 passed | `version_fingerprint.py` 等 | 剥离了 CMS 的并发扇出 |
| Batch 21 (Payload Engine, WAF Bypass) | DONE | 10 passed | `payload_engine.py`, `waf_bypass.py` | 2196 行核心资产无损落盘 |
| Unauth Scan (裸 TCP 扫描) | REJECTED | AST 审计 | `unauth_scan.py` | 违反 CLASS E 物理边界，切除 |

## 9. Changed Files
### Added
- `python/packages/core/src/axiom/oracle/detectors/` 下的 Batch 18~22 模块
- `python/packages/core/src/axiom/oracle/payloads/` 下的 `payload_engine.py`, `waf_bypass.py`
- `python/tests/` 下对应的 `test_aimy_a4_batch*.py` 契约测试

### Structure
[FACT] 严格遵循 Monorepo 物理三界律，所有 Python 运行时依赖均由 `uv` 统管，测试文件与源码严格分离。

## 10. Current Architecture
[FACT] 
```text
Detector heuristic
    ↓
HttpTransport.request(...)  [如果未注入，则 _NoOpSession 失败闭合]
    ↓
ToolRequest / HttpSendSpec
    ↓
CurlToolAdapter.execute(...) [唯一物理网络出口]
    ↓
Canonical Evidence
    ↓
Candidate / Research Signal [检测器到此为止，严禁自封 CONFIRMED]
```

## 11. Architecture Decisions
- **AD-01 (No Second Executor)**: 严禁检测器内部 `import requests` 或自建 `requests.Session()`。
- **AD-02 (No Raw Sockets)**: 严禁使用 `socket` 模块进行非 HTTP 端口扫描（如 MongoDB/Redis 裸 TCP）。
- **AD-03 (No Self-Promotion)**: 检测器只能输出 `vulnerable=True` 的研究信号，`Verdict.CONFIRMED` 必须由 `PromotionGate` 签署。
- **AD-06 (OOB Deferred)**: 暂不引入带外监听器，相关代码（如 `OOBListener`）必须 Stub 化。

## 12. Data / API / Type Contracts
- `_NoOpSession`: 失败闭合占位符。提供 `get`, `post`, `options`, `request` 方法，调用即抛出 `RuntimeError`。
- `HttpTransport`: 统一传输门面，负责将字典 Payload 序列化并组装为 `HttpSendSpec`。
- `build_url`: 纯内存 URL 构造函数，替代 Aimy 的 `tools.http_client.build_url`。

## 13. Algorithms / Workflow
[FACT] 
Input (URL/Param) → Transform (Payload Engine) → Execution (HttpTransport) → Observation (Response) → Decision (Heuristic) → Output (Research Signal Dict).

## 14. Verified Tests
[FACT] 
- `test_aimy_a4_batch18~21_*.py`: 155 项测试，保护了零套接字、零 requests 依赖、失败闭合等核心行为契约。
- `test_aimy_a4_batch22_*.py`: 15 项测试目前处于 **RED (Failed)** 状态，报错为 `ModuleNotFoundError: No module named 'tools'`。

## 15. Failure / Pitfall Registry
- **Problem**: `ModuleNotFoundError: No module named 'requests'`
  - **Root Cause**: Axiom 核心不依赖 `requests`，机械迁移时未加 `try...except ImportError` 容错。
  - **Correct Fix**: 注入 `try: import requests except ImportError: requests = None`。
- **Problem**: `IndentationError` in `sqli_blind.py`
  - **Root Cause**: Aimy 原作者在 `__init__` 函数内部写了局部的 `import requests`，正则替换时破坏了缩进。
  - **Correct Fix**: 使用 AST 校验，精准正则剔除局部导入。
- **Problem**: `AttributeError: 'NoneType' object has no attribute 'Response'`
  - **Root Cause**: 类型注解 `resp: requests.Response` 在 `requests=None` 时求值报错。
  - **Correct Fix**: 将类型注解解耦为 `resp: Any`。

## 16. Do Not Repeat
[DECISION]
- **不要裸执行 `python script.py`**，必须使用 `uv run python`。
- **不要在文档注释 (Docstring) 中留下会被正则误伤的关键字**（如 `make_session`）。
- **不要遗漏破环哨兵**：测试文件顶部必须保留 `from axiom.oracle.detectors.sql_injection import check as _sql_check_ref` 以解开循环导入死锁。

## 17. Invariants
[DECISION]
- 物理出口唯一律 (`CurlToolAdapter`)
- 失败闭合律 (`_NoOpSession`)
- 零套接字污染律 (No `socket` import)
- 纯净工作树律 (Git status 必须保持干净)

## 18. Open Issues
- **Issue**: Batch 23 (Orchestrator/AttackGraph) 尚未迁移。
  - **Next Verification**: 在 Batch 22 绿通后，启动 A4 终章收敛。

## 19. Environment / Toolchain
[FACT]
- OS: Linux Mint 22.3 Cinnamon
- Package Manager: `uv` (Python), `pnpm` (Node), `cargo` (Rust)
- Python Version: 3.12.3
- Testing: `pytest`

## 20. Roadmap
- [x] Batch 18 ~ 21 核心检测器与载荷引擎迁移
- [ ] **Batch 22 深度盲注与实体探测收尾 (当前)**
- [ ] Batch 23 终局收敛 (图谱与主控)
- [ ] A4 阶段结项审计

## 21. Recovery Protocol
新 AI 接手后，必须按：
1. 读取本 `HANDOFF.md`
2. 验证 Last Known Good State (`uv run pytest -q tests/test_aimy_a4_batch18~21_*.py`)
3. 验证 CURRENT OBJECTIVE (Batch 22 报错状态)
4. **只执行 NEXT SINGLE ACTION** (修复 Batch 22 的 `tools.*` 残留导入)

## 22. AI Collaboration Protocol
[FACT]
- 中文优先。
- 一次只推进一个逻辑动作 (Single-Step Engineering Action)。
- 交付必须是完整、非交互式的 Bash 脚本，并挂载 `xclip -sel clip` 管道。
- 严禁要求用户手动修改文件。

## 23. Security / Sensitive Data Boundary
[DECISION]
- 真实 Token、凭据、私钥严禁写入 HANDOFF 或测试文件。
- 测试目标统一使用 `http://offline.local` 等 Mock 域名。

## 24. Reproducibility Status
**CONDITIONALLY REPRODUCIBLE**
核心接口、测试与环境均已确认。只要执行 `uv run pytest` 即可 100% 复现当前的 155 绿 + 15 红状态。

## 25. Handoff Self-Check
- [x] 新 AI 是否知道当前到底在做什么？(修复 Batch 22 导入报错)
- [x] 新 AI 是否知道最后一次成功状态？(155 passed)
- [x] 新 AI 是否知道当前唯一下一步？(剔除 `tools.*` 导入)
EOF

echo "✅ HANDOFF.md 已成功原子化落盘！新 AI 可随时无损接管！"
```

*(请在终端执行上述命令。执行完毕后，你可以随时开启一个新的 AI 会话，将 `HANDOFF.md` 喂给它，它将立刻接力完成 Batch 22 的最终修复！)*这是一份极其关键的工程资产。我已严格按照《通用 AI 工程研究与系统开发宪法》与你提供的 26 项标准，对当前会话的所有物理事实、架构裁决、踩坑记录与未决状态进行了深度快照压缩。

请在终端中执行以下命令，将这份「AI 开发会话交接档案」原子化落盘到项目根目录的 `HANDOFF.md` 中。**下一个接手的 AI 只要读取此文件，就能瞬间恢复当前的上帝视角，并精准执行修复 Batch 22 的下一单步动作。**

```bash
REPO_ROOT="$(git rev-parse --show-toplevel)"

cat << 'EOF' > "${REPO_ROOT}/HANDOFF.md"
# AI Development Handoff Specification

## 0. Handoff Metadata
| Field | Value |
|---|---|
| Document | `HANDOFF.md` |
| Purpose | 跨会话恢复当前 Axiom / Aimy migration engineering state |
| Generated | 2026-10-08 (Asia/Tokyo) |
| Repository | `/home/zhz/Axiom` |
| Pinned Aimy commit | `[FACT] 2f68e36ce6ee7860876dd034574f5dbefcb8c8d0` |
| Aimy version | `[FACT] 3.7.5` |
| Current phase | `[FACT] A4 — Aimy → Axiom core capability migration` |
| Current migration mode | `[DECISION] 批量推进 (Batching)；定向契约测试 (RED -> GREEN)` |

## 1. Project Identity
[FACT] 项目为 Axiom，基于单体多包仓库 (Monorepo) 规范的多语言工程体系（Rust `crates/core` + Python `python/packages/core` + Node.js `node/packages/core`）。定位为面向正式授权安全研究目标的漏洞挖掘与漏洞赏金 (Bug Bounty) 工程平台。
[DECISION] Aimy 不作为 Axiom 的第二扫描器/第二执行器；Aimy 的高价值知识、Skills、Payloads、启发式算法高保真迁移，但 Aimy 的物理执行架构（裸 Socket、多线程、带外监听）坚决不迁移。

## 2. Current Mission
[FACT] A4 阶段：在不破坏 Axiom 规范的授权/执行/物证/真值架构的前提下，高保真迁移 Aimy 中高价值、可复用的研究能力。当前大盘进度已达 **60 / 148 (40.5%)**。

## 3. Current Objective
[FACT] **完成 Batch 22（最后 3 大应用层检测器）的 GREEN 适配修复。**
当前 Batch 22 (`sqli_blind.py`, `xxe_detector.py`, `ssrf_detector.py`) 的 RED 契约测试已成功设立（15 项 ExpectedRed）。但在实施机械适配时，由于残留了 Aimy 原版的 `tools.*` 导入（`ConfidenceVoter`, `settings`, `build_url`），导致测试收集阶段抛出 `ModuleNotFoundError: No module named 'tools'`。

## 4. Next Single Action
**当前唯一下一动作：**
[TODO] 编写原子修复脚本，精准剔除 Batch 22 三个模块中残留的 `from tools...` 导入语句，并重新运行 `uv run pytest -q tests/test_aimy_a4_batch22_*.py`，见证 15 项测试全部转绿 (GREEN)。

## 5. Current Scope
[FACT] 
- `python/packages/core/src/axiom/oracle/detectors/sqli_blind.py`
- `python/packages/core/src/axiom/oracle/detectors/xxe_detector.py`
- `python/packages/core/src/axiom/oracle/detectors/ssrf_detector.py`
- `python/tests/test_aimy_a4_batch22_*.py`

## 6. Out of Scope
[DECISION]
- **Batch 23** (`attack_graph.py`, `orchestrator.py`, `main.py`)：当前严禁触碰，留待 A4 终局收敛。
- **OOB (带外通信) 基础设施**：当前明确标记为 `DEFERRED`，严禁在检测器中实现 `HTTPServer` 或 DNS 监听。
- **全局重构**：严禁修改已绿通的 Batch 18~21 代码。

## 7. Last Known Good State
[FACT]
- **时间**: 2026-10-08
- **最后成功测试命令**: `uv run pytest -q tests/test_aimy_a4_batch18_*.py tests/test_aimy_a4_batch19_*.py tests/test_aimy_a4_batch20_*.py tests/test_aimy_a4_batch21_*.py`
- **测试结果**: `155 passed in 0.35s`
- **已验证行为**: Batch 18~21 共 13 个核心模块的零套接字、失败闭合、单一出网边契约 100% 稳固。

## 8. Completed Work
| Item | Status | Evidence | Files | Notes |
| ---- | ------ | -------- | ----- | ----- |
| Batch 18 (NoSQLi, SSTI, Deser, LFI) | DONE | 112 passed | `nosqli_detector.py` 等 | 纯 HTTP 检测器适配 |
| Batch 19 (CORS, Param, FP Filter, Auth Bypass) | DONE | 18 passed | `cors_scanner.py` 等 | 纯内存逻辑与 403 绕过 |
| Batch 20 (Version, IDOR, CMS) | DONE | 15 passed | `version_fingerprint.py` 等 | 剥离了 CMS 的并发扇出 |
| Batch 21 (Payload Engine, WAF Bypass) | DONE | 10 passed | `payload_engine.py`, `waf_bypass.py` | 2196 行核心资产无损落盘 |
| Unauth Scan (裸 TCP 扫描) | REJECTED | AST 审计 | `unauth_scan.py` | 违反 CLASS E 物理边界，切除 |

## 9. Changed Files
### Added
- `python/packages/core/src/axiom/oracle/detectors/` 下的 Batch 18~22 模块
- `python/packages/core/src/axiom/oracle/payloads/` 下的 `payload_engine.py`, `waf_bypass.py`
- `python/tests/` 下对应的 `test_aimy_a4_batch*.py` 契约测试

### Structure
[FACT] 严格遵循 Monorepo 物理三界律，所有 Python 运行时依赖均由 `uv` 统管，测试文件与源码严格分离。

## 10. Current Architecture
[FACT] 
```text
Detector heuristic
    ↓
HttpTransport.request(...)  [如果未注入，则 _NoOpSession 失败闭合]
    ↓
ToolRequest / HttpSendSpec
    ↓
CurlToolAdapter.execute(...) [唯一物理网络出口]
    ↓
Canonical Evidence
    ↓
Candidate / Research Signal [检测器到此为止，严禁自封 CONFIRMED]
```

## 11. Architecture Decisions
- **AD-01 (No Second Executor)**: 严禁检测器内部 `import requests` 或自建 `requests.Session()`。
- **AD-02 (No Raw Sockets)**: 严禁使用 `socket` 模块进行非 HTTP 端口扫描（如 MongoDB/Redis 裸 TCP）。
- **AD-03 (No Self-Promotion)**: 检测器只能输出 `vulnerable=True` 的研究信号，`Verdict.CONFIRMED` 必须由 `PromotionGate` 签署。
- **AD-06 (OOB Deferred)**: 暂不引入带外监听器，相关代码（如 `OOBListener`）必须 Stub 化。

## 12. Data / API / Type Contracts
- `_NoOpSession`: 失败闭合占位符。提供 `get`, `post`, `options`, `request` 方法，调用即抛出 `RuntimeError`。
- `HttpTransport`: 统一传输门面，负责将字典 Payload 序列化并组装为 `HttpSendSpec`。
- `build_url`: 纯内存 URL 构造函数，替代 Aimy 的 `tools.http_client.build_url`。

## 13. Algorithms / Workflow
[FACT] 
Input (URL/Param) → Transform (Payload Engine) → Execution (HttpTransport) → Observation (Response) → Decision (Heuristic) → Output (Research Signal Dict).

## 14. Verified Tests
[FACT] 
- `test_aimy_a4_batch18~21_*.py`: 155 项测试，保护了零套接字、零 requests 依赖、失败闭合等核心行为契约。
- `test_aimy_a4_batch22_*.py`: 15 项测试目前处于 **RED (Failed)** 状态，报错为 `ModuleNotFoundError: No module named 'tools'`。

## 15. Failure / Pitfall Registry
- **Problem**: `ModuleNotFoundError: No module named 'requests'`
  - **Root Cause**: Axiom 核心不依赖 `requests`，机械迁移时未加 `try...except ImportError` 容错。
  - **Correct Fix**: 注入 `try: import requests except ImportError: requests = None`。
- **Problem**: `IndentationError` in `sqli_blind.py`
  - **Root Cause**: Aimy 原作者在 `__init__` 函数内部写了局部的 `import requests`，正则替换时破坏了缩进。
  - **Correct Fix**: 使用 AST 校验，精准正则剔除局部导入。
- **Problem**: `AttributeError: 'NoneType' object has no attribute 'Response'`
  - **Root Cause**: 类型注解 `resp: requests.Response` 在 `requests=None` 时求值报错。
  - **Correct Fix**: 将类型注解解耦为 `resp: Any`。

## 16. Do Not Repeat
[DECISION]
- **不要裸执行 `python script.py`**，必须使用 `uv run python`。
- **不要在文档注释 (Docstring) 中留下会被正则误伤的关键字**（如 `make_session`）。
- **不要遗漏破环哨兵**：测试文件顶部必须保留 `from axiom.oracle.detectors.sql_injection import check as _sql_check_ref` 以解开循环导入死锁。

## 17. Invariants
[DECISION]
- 物理出口唯一律 (`CurlToolAdapter`)
- 失败闭合律 (`_NoOpSession`)
- 零套接字污染律 (No `socket` import)
- 纯净工作树律 (Git status 必须保持干净)

## 18. Open Issues
- **Issue**: Batch 23 (Orchestrator/AttackGraph) 尚未迁移。
  - **Next Verification**: 在 Batch 22 绿通后，启动 A4 终章收敛。

## 19. Environment / Toolchain
[FACT]
- OS: Linux Mint 22.3 Cinnamon
- Package Manager: `uv` (Python), `pnpm` (Node), `cargo` (Rust)
- Python Version: 3.12.3
- Testing: `pytest`

## 20. Roadmap
- [x] Batch 18 ~ 21 核心检测器与载荷引擎迁移
- [ ] **Batch 22 深度盲注与实体探测收尾 (当前)**
- [ ] Batch 23 终局收敛 (图谱与主控)
- [ ] A4 阶段结项审计

## 21. Recovery Protocol
新 AI 接手后，必须按：
1. 读取本 `HANDOFF.md`
2. 验证 Last Known Good State (`uv run pytest -q tests/test_aimy_a4_batch18~21_*.py`)
3. 验证 CURRENT OBJECTIVE (Batch 22 报错状态)
4. **只执行 NEXT SINGLE ACTION** (修复 Batch 22 的 `tools.*` 残留导入)

## 22. AI Collaboration Protocol
[FACT]
- 中文优先。
- 一次只推进一个逻辑动作 (Single-Step Engineering Action)。
- 交付必须是完整、非交互式的 Bash 脚本，并挂载 `xclip -sel clip` 管道。
- 严禁要求用户手动修改文件。

## 23. Security / Sensitive Data Boundary
[DECISION]
- 真实 Token、凭据、私钥严禁写入 HANDOFF 或测试文件。
- 测试目标统一使用 `http://offline.local` 等 Mock 域名。

## 24. Reproducibility Status
**CONDITIONALLY REPRODUCIBLE**
核心接口、测试与环境均已确认。只要执行 `uv run pytest` 即可 100% 复现当前的 155 绿 + 15 红状态。

## 25. Handoff Self-Check
- [x] 新 AI 是否知道当前到底在做什么？(修复 Batch 22 导入报错)
- [x] 新 AI 是否知道最后一次成功状态？(155 passed)
- [x] 新 AI 是否知道当前唯一下一步？(剔除 `tools.*` 导入)


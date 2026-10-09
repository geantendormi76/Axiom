
# AI Development Handoff Specification

## 0. Handoff Metadata
| Field | Value |
|---|---|
| Document | `HANDOFF.md` |
| Purpose | 跨会话恢复当前 Axiom / Aimy migration engineering state |
| Generated | 2026-10-09 09:50 (Asia/Tokyo) |
| Repository | `/home/zhz/Axiom` |
| Pinned Aimy commit | `[FACT] 2f68e36ce6ee7860876dd034574f5dbefcb8c8d0` |
| Aimy version | `[FACT] 3.7.5` |
| Current phase | `[FACT] A13~A15 — Full-Chain Research Pipeline Integration` |
| Current migration mode | `[DECISION] 物理实弹验证与全链路因果集成` |

## 1. Project Identity
[FACT] 项目为 Axiom，基于单体多包仓库 (Monorepo) 规范的多语言工程体系（Rust `crates/core` + Python `python/packages/core` + Node.js `node/packages/core`）。定位为面向正式授权安全研究目标的漏洞挖掘与漏洞赏金 (Bug Bounty) 工程平台。
[DECISION] Aimy 不作为 Axiom 的第二扫描器/第二执行器；Aimy 的高价值知识、Skills、Payloads、启发式算法高保真迁移，但 Aimy 的物理执行架构（裸 Socket、多线程、带外监听）坚决不迁移。

## 2. Current Mission
[FACT] A13~A15 阶段：将已完成高保真迁移的 Aimy 核心算子（Batch 18~23）接入 Axiom 的 12 步不可逆因果全真值链，并在真实的本地物理回环测试桩 (`AimyLabServer`) 上完成实弹验证与物证防污染认证。

## 3. Current Objective
[FACT] **修复 A15 物证防污染认证测试套件 (`test_aimy_a15_certification.py`) 中的 `TypeError`。**
当前 A13 (Fixture-First) 与 A14 (Full-Chain Integration) 已 100% 绿通。但在运行 A15 认证测试时，`test_05_clean_traffic_evidence_preserves_canonical_truth_against_hallucination` 抛出 `TypeError`。报错行位于 `judge.verify(candidate_finding, originator_id="hunter-alice", force_reject=True, ...)`，疑似 `IndependentVerifier.verify` 方法签名不支持 `force_reject` 等 kwargs。

## 4. Next Single Action
**当前唯一下一动作：**
[TODO] 编写原子探针，提取 `axiom.gates.verification.IndependentVerifier.verify` 的真实方法签名与源码，根据真实契约修复 `test_aimy_a15_certification.py` 中的第 5 个测试用例，并重新运行 A15 测试套件直至全绿。

## 5. Current Scope
[FACT] 
- `python/tests/test_aimy_a15_certification.py`
- `python/packages/core/src/axiom/gates/verification.py` (IndependentVerifier)

## 6. Out of Scope
[DECISION]
- 严禁修改已绿通的 A13 与 A14 测试套件。
- 严禁修改 Aimy 迁移算子内部逻辑。
- 严禁引入新的网络传输层或绕过 `HttpTransport`。

## 7. Last Known Good State
[FACT]
- **时间**: 2026-10-09 09:50 (Asia/Tokyo)
- **最后成功测试命令**: `uv run pytest -v tests/test_aimy_a14_full_chain_integration.py`
- **测试结果**: `1 passed in 2.15s`
- **已验证行为**: 12 步因果全真值链在真实物理网络 (POSIX curl -> 127.0.0.1) 下 100% 贯通，成功生成 SARIF 与 OpenVEX 交付物。

## 8. Completed Work
| Item | Status | Evidence | Files | Notes |
| ---- | ------ | -------- | ----- | ----- |
| Batch 18~23 Migration | DONE | 180 passed | `detectors/*.py` 等 | 18 个核心模块全量归仓，血统账本已同步 |
| HttpTransport Duck Typing | DONE | 4 passed | `transport.py` | 扩充 `.get()/.post()` 门面，无缝兼容 Aimy 算子 |
| A13 Fixture-First Verification | DONE | 10 passed | `aimy_lab_server.py` | 100% 原装复用 Aimy 官方靶场，10 大黄金端点零误报零漏报 |
| A14 Full-Chain Integration | DONE | 1 passed | `test_aimy_a14_full_chain_integration.py` | 12 步因果真值链物理贯通 |
| A15 Certification | PARTIAL | 4 passed, 1 failed | `test_aimy_a15_certification.py` | 前 4 个不变量已证明，第 5 个抛出 TypeError |

## 9. Changed Files
### Added
- `python/tests/fixtures/aimy_lab_server.py` (Aimy 官方靶场原装移植)
- `python/tests/test_aimy_a13_lab_verification.py`
- `python/tests/test_aimy_a14_full_chain_integration.py`
- `python/tests/test_aimy_a15_certification.py`

### Modified
- `python/packages/core/src/axiom/tools/transport.py` (增加鸭子类型门面)
- `python/tests/test_http_transport.py`

## 10. Current Architecture
[FACT] 
```text
控制面 (Control Plane / 认知层):
  - Aimy 迁移认知图谱 / Planner / Hypothesis
  - 职责：只负责「思考、猜想、生成实验方案」
  - 地位：LLM proposal ≠ technical fact (假说不是事实)
           │ 提交候选请求 (HttpSendSpec)
           ▼
数据面 (Data Plane / 物理执行层):
  - HttpTransport ➔ RoE 门禁 ➔ CurlToolAdapter (POSIX curl)
  - 职责：绝对物理隔离、交战规则强制检查、原始物证采集
  - 地位：真正决定「能不能发包、发什么包、记录什么真值」
```

## 11. Architecture Decisions
[DECISION]
- **Fixture-First (测试桩先行)**: 拒绝自研假靶场，100% 原装复用 Aimy 官方 `lab_server.py` 作为物理实弹验证基准。
- **Duck Typing for Transport**: 在 `HttpTransport` 上扩充 `.get()` / `.post()` 门面，欺骗检测器使其以为在使用 `requests`，实则所有流量被强制送入受控审计沙箱。
- **Anti-Contamination (防污染)**: Aimy says vulnerable != CONFIRMED。Aimy 算子只能产出候选信号，必须经过双盲复验与单一晋级边。

## 12. Data / API / Type Contracts
[FACT]
- `HttpTransport.request/get/post`: 统一返回 `TransportResponse` (包含 `status_code`, `text`, `raw_bytes`, `content_hash`)。
- `FindingRecord`: 必须包含 `finding_id`, `verdict`, `fingerprint`, `title`, `description`。
- `Candidate.to_finding_record`: 标准工厂方法，自动无损封装核心字段。

## 13. Algorithms / Workflow
[FACT] 12 步不可逆因果全真值链：
`Skill` ➔ `Graph` ➔ `Planner` ➔ `RoE` ➔ `HttpTransport (curl)` ➔ `Evidence` ➔ `Aimy Oracle` ➔ `Candidate` ➔ `Fresh Verifier` ➔ `Independent Verifier` ➔ `PromotionGate` ➔ `BountyGate` ➔ `Projector`

## 14. Verified Tests
[FACT]
- `test_aimy_a13_lab_verification.py`: 验证 10 大黄金端点在物理 curl 下的 100% 检出与零误报。
- `test_aimy_a14_full_chain_integration.py`: 验证 12 步真值链的物理贯通。
- `test_aimy_a15_certification.py`: 验证防污染不变量（当前 test_05 失败）。

## 15. Failure / Pitfall Registry
- **Problem**: `AssertionError: True is not false : 干净端点严禁误报 LFI`
  - **Root Cause**: AI 凭空自研了 `/clean` 靶场路由，返回了不符合真实 HTTP 报文特征的脏数据，导致高保真检测器产生假阳性。
  - **Correct Fix**: 物理回滚自研代码，100% 原装移植 Aimy 官方黄金标准靶场 `lab_server.py`。
  - **Future Prevention**: 严禁无依据自创核心算法或靶场，复用 > 重造。
- **Problem**: `TypeError: BountyEligibilityGate.evaluate() got an unexpected keyword argument 'endpoint_ref'`
  - **Root Cause**: 盲猜了 `evaluate` 的入参。
  - **Correct Fix**: 使用探针提取真实签名，修正为 `scope=self.scope`。
- **Problem**: `TypeError: FindingRecord.__init__() missing 2 required positional arguments: 'title' and 'description'`
  - **Root Cause**: 直接实例化 `FindingRecord` 遗漏了必填字段。
  - **Correct Fix**: 使用标准工厂方法 `Candidate.to_finding_record()`。

## 16. Do Not Repeat
[DECISION]
- **不要自研靶场**：官方有黄金标准时，必须原装复用。
- **不要猜接口签名**：遇到 `TypeError` 必须先用探针提取真实源码签名。
- **不要跳过物理验证**：所有网络请求必须走 `HttpTransport` 驱动的真实 `curl`。

## 17. Invariants
[DECISION]
- **单一物理出口律**: 所有出网必须经过 `CurlToolAdapter`。
- **失败闭合律**: `sess=None` 时必须回退至 `_NoOpSession`。
- **零自我确权律**: 检测器绝对禁止输出 `Verdict.CONFIRMED`。
- **物证哈希抗篡改**: `content_hash` 必须由原始二进制字节生成，严禁被主观评分污染。

## 18. Open Issues
- **Issue**: A15 `test_05_clean_traffic_evidence_preserves_canonical_truth_against_hallucination` 抛出 `TypeError`。
  - **Impact**: 阻断 A15 认证测试套件绿通。
  - **Next Verification**: 探查 `IndependentVerifier.verify` 的真实签名并修复调用。

## 19. Environment / Toolchain
[FACT]
- OS: Linux Mint 22.3 Cinnamon
- Package Manager: `uv` (Python), `pnpm` (Node), `cargo` (Rust)
- Python Version: 3.12.3
- Testing: `pytest`

## 20. Roadmap
- [x] A0~A12: 核心检测器与载荷引擎迁移 (Batch 18~23)
- [x] A13: Fixture-First Verification (测试桩先行验证)
- [x] A14: Full Chain Integration (全链条纵向集成)
- [ ] **A15: Evidence & Verification Certification (物证防污染认证) [当前]**
- [ ] A16: Live Canary (授权实弹金丝雀)
- [ ] A17: Bounty Research Pipeline (法定赏金交付)

## 21. Recovery Protocol
新 AI 接手后，必须按：
1. 读取本 `HANDOFF.md`
2. 验证 Last Known Good State (`uv run pytest -v tests/test_aimy_a14_full_chain_integration.py`)
3. 验证 CURRENT OBJECTIVE (A15 test_05 报错状态)
4. **只执行 NEXT SINGLE ACTION** (探查 `IndependentVerifier.verify` 签名并修复 A15 测试)

## 22. AI Collaboration Protocol
[FACT]
- 中文优先。
- 一次只推进一个逻辑动作 (Single-Step Engineering Action)。
- 交付必须是完整、非交互式的 Bash 脚本，并挂载 `xclip -sel clip` 管道。
- 严禁要求用户手动修改文件。
- 遇到报错必须先用探针提取真实源码，严禁盲猜。

## 23. Security / Sensitive Data Boundary
[DECISION]
- 真实 Token、凭据、私钥严禁写入 HANDOFF 或测试文件。
- 物理实弹测试统一使用 `127.0.0.1` 本地回环与动态随机端口 (`0`)。

## 24. Reproducibility Status
**FULLY REPRODUCIBLE**
核心接口、算法、环境、依赖和测试均已确认。只要执行 `uv run pytest` 即可 100% 复现当前的 A13/A14 绿通与 A15 报错状态。

## 25. Handoff Self-Check
- [x] 一个新 AI 是否知道当前到底在做什么？(修复 A15 test_05 的 TypeError)
- [x] 一个新 AI 是否知道最后一次成功状态？(A14 1 passed)
- [x] 一个新 AI 是否知道最后修改了哪些文件？(新增了 A13/A14/A15 测试与靶场)
- [x] 一个新 AI 是否知道为什么这么设计？(控制面与数据面物理隔离)
- [x] 一个新 AI 是否知道哪些行为不能破坏？(单一物理出口、防污染不变量)
- [x] 一个新 AI 是否知道当前唯一下一步？(探查 verify 签名并修复)
- [x] 一个新 AI 是否知道当前阶段不能做什么？(严禁修改 A13/A14 与检测器逻辑)
- [x] 一个新 AI 是否知道如何运行测试？(`uv run pytest`)
- [x] 一个新 AI 是否知道哪些信息尚未确定？(`IndependentVerifier.verify` 的确切 kwargs)
- [x] 一个新 AI 是否能够在源码缺失部分情况下依据文档继续恢复？(是，探针脚本已就绪)


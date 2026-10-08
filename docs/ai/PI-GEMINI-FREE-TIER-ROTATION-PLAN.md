# Pi Agent — Gemini 3.8 Flash 多 API-key 免费层轮换方案 (Plan)

> 状态：`PLAN_ONLY`（仅方案审查与落盘，不实现、不跑全量测试）
> 目标模型：`gemini-3.8-flash`
> 密钥数量：`3`
> 是否改动 Axiom production：`false`
> 是否改动 Pi 核心源码：`false`

---

## 0. 结论速览 (Executive Summary)

| 项 | 值 |
|---|---|
| Pi 实际版本 | `0.99.2` |
| 目标模型 | `gemini-3.8-flash`（固定，不做降级） |
| 密钥数 | `3`（对应 3 个独立 Google Cloud projects） |
| 架构 | Pi 只认一个 canonical provider endpoint（本地 router） |
| Router 监听 | `127.0.0.1`（仅 localhost） |
| 轮换算法 | round-robin + 429 cooldown + key quarantine + retry-next-key |
| 单请求切换上限 | 至多 **1 次** key 切换，禁止无限 retry |
| 是否改动 Pi 核心 | 否 |
| 是否改动 Axiom prod | 否 |
| 是否接入 OpenRouter | 否 |
| 是否加入其它 provider | 仅 Gemini |

---

## 1. 当前 Pi 原生 Gemini 能力 (Current Native Gemini Capability)

通过审查确认：

- **Pi 没有原生的 Gemini 原生 provider 类型**。Pi 的模型接入统一走 `openai-completions` API 风格，即「向某个 `baseUrl` 发 OpenAI 兼容的 `/chat/completions` 请求」。
- 现有 `~/.pi/agent/models.json` 已定义 provider `gemini-gateway`：
  - `baseUrl`: `http://127.0.0.1:8085/v1`
  - `api`: `openai-completions`
  - `apiKey`: `gemini-local-pool`（**占位字符串，非真实密钥**）
  - 模型列表：`gemini-3.8-flash`（reasoning=true, 1M context, max 8192）、`gemini-3.5-flash`（fallback）
- `~/.pi/agent/settings.json` 已将 `defaultProvider = gemini-gateway`、`defaultModel = gemini-3.8-flash`。
- **关键事实：当前没有任何进程监听 `127.0.0.1:8085`**（`ss -ltnp` 仅见 `8080` 上的 `llama-server`）。也就是说，Pi 目前指向的本地 gateway **尚未实现/未运行**。
- `~/.pi/agent/auth.json` 内容为空 `{}`，Pi 的鉴权不依赖该文件，而是依赖各 provider 的 `apiKey` 字段与 `models.json`。

**结论**：Pi 能消费 Gemini 的唯一通道是「OpenAI 兼容的本地 baseUrl」。原生 Pi 无法直接对 Google Gemini 官方 API 做多 key 轮换。

---

## 2. 为什么 `GEMINI_API_KEYS` 不是 Pi 原生配置

- Pi 的配置来源是 `~/.pi/agent/models.json`（provider 定义）+ `settings.json`（默认 provider/model）+ `install` 下的配置注入体系。
- `.env` 中的 `GEMINI_API_KEYS` 是一个**自定义 shell 环境变量**，其值为**逗号分隔的多个 key 拼接串**（形如 `KEY_A,KEY_B,KEY_C`）。
- Pi **不会**解析 `.env` 里的逗号分隔多 key，也**没有**针对 `GEMINI_API_KEYS` 这个变量名的原生处理逻辑。它只是某个外部脚本/旧流程遗留的载体。
- 因此 `GEMINI_API_KEYS` 是**应用层/脚本层**的约定，**不是 Pi provider 层**的原生能力。若直接把它喂给 Pi，Pi 只会把整串当作一个 `apiKey` 字符串发出，必然失败。

**推论**：必须在一层「本地 key-router」里解析多 key 并做轮换，再向 Pi 暴露一个统一的 canonical endpoint。

---

## 3. 采用 local key-router 的理由 (Why Local Key-Router)

1. **Pi 只认 OpenAI 兼容 endpoint**：router 把 `gemini-3.8-flash` 包装成 `/v1/chat/completions` 兼容接口，Pi 无需任何改动即可接入。
2. **单点抽象**：Pi 只看到一个 canonical provider endpoint（`http://127.0.0.1:<PORT>/v1`），对后端 3 个 key / 3 个 project 完全无感知。
3. **复用现有配置**：可直接复用 `models.json` 里已存在的 `gemini-gateway` provider（`baseUrl` 指向 router 端口），无需新增 provider 或改 Pi 核心。
4. **本地隔离**：router 仅监听 localhost，密钥不出本机、不进网络。
5. **可控的轮换策略**：round-robin / cooldown / quarantine / retry-next-key / 单次切换上限，都能在此层精确实现，而不依赖 Pi 内置逻辑。

---

## 4. 配额独立性前提：3 keys 必须对应 3 个独立 Google projects

- Google AI Studio / Gemini API 的**免费层 quota 是按 Google Cloud project（或 API key 绑定的 project）维度计数的**。
- 若 3 个 key 来自**同一个 project**，它们**共享同一份 quota**，轮换无法扩展总量，429 仍会整体出现。
- **强制要求**：`GEMINI_API_KEY_1 / _2 / _3` 必须分别绑定 **3 个不同的 Google Cloud project**，各自拥有独立的免费额度，轮换才能真扩展可用配额。
- 这是本方案成立的**前置数据契约**；实施前需由人工确认 3 个 key 分属 3 个 project（方案层不验证、不存储）。

---

## 5. 固定模型 (Fixed Model)

- 全链路固定为 `gemini-3.8-flash`。
- router 对外暴露的模型 id 固定为 `gemini-3.8-flash`，与 `models.json` 中 `gemini-gateway` 的模型 id 保持一致。
- **不做** `gemini-3.5-flash` 等其它模型的自动降级（见第 6 节「明确不做」）。

---

## 6. 轮换与容错策略 (Rotation & Fault Handling)

### 6.1 Round-Robin
- 每个**新请求**按索引 `i = (i + 1) mod 3` 顺序选取 key，实现负载均衡。
- 索引状态保存在 router 进程内存（或本地小文件），不随请求跨进程。

### 6.2 429 Cooldown
- 当某 key 返回 `429`（速率超限）时，该 key 进入 cooldown，**本次请求不立即重试该 key**，直接走 `retry-next-key`。
- cooldown 时长可配置（建议起步 `30s`），期间该 key 不参与 round-robin 候选。

### 6.3 Key Quarantine
- 连续失败（如连续 `N` 次 `429`，`N` 建议 `3`）或连续 `5xx` 时，该 key 进入 **quarantine**（隔离），从候选池移除一段时间（建议起步 `300s`）。
- quarantine 期间仅在该 key cooldown 结束且通过一次轻量 health-check 后才可回归候选池。

### 6.4 Retry-Next-Key
- 遇到 `429`/超时/`5xx` 时，选择**下一个**可用 key 重试，而非重发同一 key。
- 重试目标排除当前 key、cooldown 中、quarantine 中的 key。

### 6.5 单请求最多一次切换（防无限 retry）
- **硬约束**：单个原始请求，key 切换次数 **≤ 1**。
- 即：原始 key 失败 → 至多切换到下一个 key 再发 **1 次**；若仍失败，则**直接返回错误**给 Pi，不再继续切换/重试。
- 目的：避免一个请求无限消耗所有 key 导致整体配额被单请求打爆。
- 实现方式：请求级计数器 `switches_used`，`> 0` 后禁止再次切换。

### 6.6 密钥安全 (Key Handling)
- **不记录 API key**：router 日志、metrics 中只记录 key 的**匿名索引/标签**（如 `key#2`），绝不记录 key 字符串本身。
- **不把 key 写入 session/log**：Pi 的 session 记录、错误堆栈、trace 中不得出现 key 明文。
- key 仅从**环境变量**读取，内存中使用，进程退出即销毁。
- router 仅监听 `localhost`，不对外网暴露，降低密钥泄露面。

---

## 7. 配置变量设计 (Config Variables)

> 仅变量名，**不输出任何 value**。

```env
GEMINI_API_KEY_1=
GEMINI_API_KEY_2=
GEMINI_API_KEY_3=
GEMINI_MODEL=gemini-3.8-flash
```

- router 启动时从上述 3 个独立环境变量读取 key（**不再是**逗号分隔的 `GEMINI_API_KEYS` 单串），各自绑定独立 project。
- `GEMINI_MODEL` 固定为 `gemini-3.8-flash`。
- （可选）路由端口 `GEMINI_ROUTER_PORT`，默认 `127.0.0.1:8085`，与现有 `models.json` 的 `gemini-gateway.baseUrl` 对齐。

---

## 8. Pi 侧接入方式 (No Core Changes)

- **不修改 Pi 核心源码**。
- 仅复用/微调 `~/.pi/agent/models.json` 中的 `gemini-gateway` provider：
  - `baseUrl` → `http://127.0.0.1:<GEMINI_ROUTER_PORT>/v1`
  - `apiKey` → 固定占位值（如 `local-router`），因为真实 key 由 router 管理，Pi 无需知道。
  - 模型 `id` 保持 `gemini-3.8-flash`。
- Pi 只看到这个 canonical endpoint，对后端 3 key/3 project 无感知。

---

## 9. 明确不做 (Out of Scope)

| 项 | 说明 |
|---|---|
| 不修改 Pi 核心源码 | 轮换逻辑全在本地 router 层 |
| 不修改 Axiom production | 仅落盘方案 + 本地 router + Pi 配置，不动 prod |
| 不接入 OpenRouter | 直连 Google Gemini 官方 API |
| 不加入其它 provider | 仅 Gemini，固定 `gemini-3.8-flash` |
| 不做并发 fan-out | 顺序 round-robin，不并行分发同一请求 |
| 不做自动模型降级 | 固定单模型，不做 `3.8→3.5` 之类降级 |
| 不做 key sharing / public proxy | key 不共享、不对外代理，仅 localhost |

---

## 10. 实施顺序 (Implementation Order)

```
PLAN → ROUTER → PI CONFIG → SMOKE TEST → USE IN WORKFLOW
```

1. **PLAN**（本次）：本方案审查与落盘。
2. **ROUTER**：实现 local key-router（round-robin + 429 cooldown + quarantine + retry-next-key + 单请求 ≤1 切换 + 不记录 key + 仅 localhost）。
3. **PI CONFIG**：把 `models.json` 的 `gemini-gateway.baseUrl` 指向 router endpoint，固定 `apiKey` 占位值。
4. **SMOKE TEST**：单请求冒烟（正常、429 切换、quarantine、单次切换上限、日志无 key）。
5. **USE IN WORKFLOW**：接入日常 pi 调用，持续观察配额与 429 情况。

---

## 11. 风险与前置条件 (Risks & Preconditions)

- **前置**：3 key 必须分属 3 个独立 project（否则配额不独立，轮换无意义）。实施前需人工确认。
- **风险**：免费层对单 project 的 RPM/TPM 限制可能仍触发 429；单请求 ≤1 切换是主动取舍（防单请求打爆配额）。
- **风险**：router 进程需常驻，需有进程管理（systemd/supervisor）保证 Pi 指向的 endpoint 始终可用。
- **安全**：key 仅环境变量 + 内存；日志/session 不落地 key 明文。

---

## 12. 落盘产物 (Deliverables)

- 本文件：`docs/ai/PI-GEMINI-FREE-TIER-ROTATION-PLAN.md`
- 不生成代码、不运行测试、不改动 prod。

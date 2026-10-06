## 1. 物理事实与当前工具链路审计

通过物理源码与离线契约测试，证实以下关键工程事实：

1. **HTTP 物理执行路径的绝对唯一性**：
   - `[事实] (Fact)` `HttpTransport` 并非独立的发包引擎，它只是一个高层门面 (Façade)；其内部发包 `100%` 封装为 `ToolRequest(tool_type=ToolType.CURL)` 并强制分发至 `CurlToolAdapter.execute()`；
   - `[事实] (Fact)` 系统内部**绝对不存在**平行的 `requests.request()`、裸 `urllib` 或第三方异步客户端出网代码，全局物理出网链路有且仅有一条。

2. **进程隔离与凭据物理防御的完备性**：
   - `[事实] (Fact)` `CurlToolAdapter` 在物理调用 `subprocess.run` 时，**显式启用了成对命令生成机制**（`actual_cmd` vs `redacted_cmd`）；
   - `[事实] (Fact)` 所有敏感标头（Authorization, Cookie, Token）均通过权限为 `0600` 的临时配置文件 (`-K`) 写入，进程参数 (`argv`) 中只有 `-K <tmp_path>`，彻底消除了操作系统的 `/proc/$PID/cmdline` 窥探风险；
   - `[事实] (Fact)` 临时文件在 `finally` 块中通过 `os.unlink` 强制销毁；日志与物证中仅保留脱敏后的 `redacted_command`。

3. **物理前置门禁与原始物证不可变性**：
   - `[事实] (Fact)` `RoEEnforcementGate.assert_allowed()` 在接触套接字前的最后一毫秒强制执行，越界资产直接抛出 `OutOfScopeError` / `RoEBoundaryViolationError`，**绝对阻断子进程启动**；
   - `[事实] (Fact)` `ToolResult.raw_bytes` 直接读取套接字原始二进制字节，并在 `ToolResult.create()` 中即时派生不可变的 SHA-256 `content_hash`；当发生报文损坏时（`PARSE_FAILURE`），状态码被强行置为 `None`，严防伪造 200 污染事实链。

---

## 2. 对齐 Pi Agent 官方规范：技能与工具网关映射

严格对照 Pi 官方规范《Agent Skills Specification》（`技能.md`）：

1. **预授权工具清单 (Pre-Approved Tool List / `allowed-tools`) 语义映射**：
   - `[事实] (Fact)` Pi 技能剧本中的 `allowed-tools: [curl, ffuf]` 是官方声明的静态工具白名单；
   - `[决定] (Decision)`：**声明不等于特权，工具执行必须由 Axiom Core 物理接管**。
     - Pi 的 LLM 加载技能时，模型感知到该技能允许使用 `curl` 或 `ffuf`；
     - 但当 Pi 尝试调用工具时，**严禁在宿主机直接执行自由格式的 bash 命令行**；
     - 该调用必须映射至 Axiom 的强类型 `ToolType`，并通过 Axiom 的 `ToolRequest` 进入网关；若调用的工具不在当前激活技能的 `allowed-tools` 中，Axiom Core 立即拒绝。

2. **消灭自由文本逃生后门 (Elimination of Escape Hatches)**：
   - `[事实] (Fact)` `HttpSendSpec` 是一个强类型、不可变的封闭数据结构（`__post_init__` 使用 `object.__setattr__`，自动剔除首尾空格并将动词大写）；
   - `[决定] (Decision)`：严禁在 `HttpSendSpec` 或任何工具规格中引入 `extra_args: List[str]` 或 `raw_command: str` 逃生后门，防止模型绕过参数结构注入任意 CLI 选项。

---

## 3. D5 核心技术决算：全工具接入的“五大统一铁律”

当前 `ToolType` 枚举中已预留未来扩展工具：`CURL`, `FFUF`, `NUCLEI`, `KATANA`, `HTTPX`, `PLAYWRIGHT`。为杜绝未来因工具扩充而破坏系统的真值链与交战规则，**正式确立未来接入任何外部工具必须遵循的“五大统一铁律”**：

### 铁律 1：统一强类型输入契约 (Unified Typed Input Spec)
- 任何工具必须定义类似 `HttpSendSpec` 的强类型操作规范（如 `FfufScanSpec`, `PlaywrightPageSpec`），并在 `ToolRequest.spec` 中承载；
- 严禁直接接收任意字符串格式的 CLI 参数，必须由适配器负责组装底层命令行。

### 铁律 2：统一前置 RoE 门禁 (Mandatory Pre-Execution RoE Gate)
- 任何工具适配器在触发外部进程、网络连接或浏览器导航的**前一毫秒**，必须强制调用：
  ```python
  RoEEnforcementGate.assert_allowed(url=target_url, method=verb, scope=scope)
  ```
- 违背范围一票否决，坚决杜绝“先运行、再发现越界”的违法行为。

### 铁律 3：统一凭据物理隔离 (Credential Physical Isolation)
- 凭据（Token、Cookie、API-Key）绝对不进入进程命令行参数（`argv`）；
- 必须通过 `0600` 临时配置文件、标准输入管道（Stdin）或执行期受限环境变量注入；
- 适配器必须同时构建成对的执行命令 (`actual_cmd`) 与脱敏命令 (`redacted_cmd`)，严禁在日志中记录明文凭据。

### 铁律 4：统一物理原始物证 (Raw Physical Artifacts as Truth)
- 任何工具执行完毕后，必须捕获未经加工的物理原始输出（套接字响应原始字节、HAR 网络包、原始 JSON 流），直接写入 `ToolResult.raw_bytes`；
- `content_hash` 必须直接对原始字节做 SHA-256 计算，严禁二次转译后再哈希；
- 工具的结构化解析结果只能作为只读属性，绝不能覆盖原始物理字节真值。

### 铁律 5：统一默认安全边界策略 (Secure Defaults)
- 任何工具的执行策略必须继承 `ToolExecutionPolicy`：
  - 默认强制开启 TLS 证书校验 (`verify_tls=True`)；
  - 协议 Scheme 严格限制在 `allowed_schemes=("http", "https")`；
  - 必须设定严格的物理超时（如 10s）与报文体积硬限制（如 10MB）。

---

## 4. 特殊工具族（无头浏览器与扫描器）的边界锁定

针对未来接入的非 cURL 工具，做出专项权威界定：

1. **浏览器自动化 (Browser Automation / `PLAYWRIGHT`) 边界**：
   - `[决定] (Decision)`：Playwright **绝不是第二个自主 Agent 状态机**；它在 Axiom 中纯粹是一个 `ToolType.PLAYWRIGHT` 的受控物理执行器；
   - 浏览器的每次页面导航 (`page.goto`) 必须在前置穿透 `RoEEnforcementGate`；
   - 浏览器网络交互必须记录完整的 HAR 二进制流或关键资源响应字节，作为 `ToolResult.raw_bytes` 存证，杜绝不受审计的动态执行。

2. **模糊测试与测绘工具 (`FFUF` / `NUCLEI` / `KATANA`) 边界**：
   - `[决定] (Decision)`：外部工具的执行结果必须被收敛为标准的存证清单或匹配快照；
   - 外部扫描工具产生漏洞假说后，**绝不可直接标记为 CONFIRMED**，必须退回给 Axiom 的 `FreshSandboxVerifier` 按最小自洽 PoC 实施双盲重放。

---

## 5. D5 契约全景判定矩阵 (Tool Gateway Decision Table)

| 工具类型 (`ToolType`) | 适配器实现 (Adapter Class) | 强类型输入契约 (Input Spec) | 凭据隔离机制 (Credential Isolation) | 物理出网前门禁 (Pre-Flight Gate) | 物理真值交付 (Raw Artifact Output) | 超时与熔断保护 (Timeout & Limit) | 状态 |
|---|---|---|---|---|---|---|---|
| **`CURL`** | `CurlToolAdapter` | `HttpSendSpec` (不可变封闭结构) | `0600` 临时配置文件 (`-K`)，argv 绝对无明文 | `RoEEnforcementGate` 域名/路径/动词一票否决 | `ToolResult.raw_bytes` (套接字二进制) + SHA-256 | `timeout_seconds + 2`，超时返回 `TIMEOUT` | **`ACTIVE / VERIFIED`** |
| **`FFUF`** | `FfufToolAdapter` *(规范待接)* | `FfufScanSpec` (封闭词表与路径) | 临时配置文件 (`-config`) 或环境注入 | `RoEEnforcementGate` 针对扫描 Base URL 校验 | 原始扫描结果 JSONL/字节流 + 命中端点物理字节 | 进程级硬超时 + 速率限制 (`-rate`) | **`SPEC_LOCKED`** |
| **`NUCLEI`** | `NucleiToolAdapter` *(规范待接)* | `NucleiScanSpec` (指定受审模板) | 标头临时配置文件 (`-H @file`) | `RoEEnforcementGate` 目标资产边界断言 | 原始执行日志与 HTTP 交互报文字节 | 模板执行单次超时限制 | **`SPEC_LOCKED`** |
| **`KATANA`** | `KatanaAdapter` / 现有脚本 | 规范资产清单 / URL | 鉴权 Cookie 经由凭据句柄安全解析 | 主机资产作用域白名单 (`is_target_host`) | 归一化解构与下载代码 SHA-256 清单 | 网络并发连接数上限 | **`ACTIVE (Recon)`** |
| **`PLAYWRIGHT`** | `PlaywrightAdapter` *(规范待接)* | `BrowserActionSpec` (受限操作流) | 隔离 BrowserContext，注入受限 Cookie | 每次 `goto`/`fetch` 触发 RoE 校验 | 原始 HAR 报文流 / 页面网络快照原始字节 | 页面渲染超时 (默认 10s) | **`SPEC_LOCKED`** |

---

## 6. 宪法红线核验与决算结论

依据《通用 AI 工程研究与系统开发宪法》核实本次 D5 决算：
1. **彻底消灭第二执行器 (宪法原则 P07)**：
   - 证实了当前物理出网有且仅有 `CurlToolAdapter` 一条路径；未来任何工具必须挂载于 Tool Gateway，统一由 `ToolRequest` 驱动，杜绝第二执行器。
2. **交战规则硬拦截时序 (宪法原则 P06)**：
   - 证明了物理触网前最后一毫秒执行 RoE 校验，坚决杜绝“请求发出后再解释越界”。
3. **真实物理证据单一真值源 (宪法原则 P01 & 白皮书铁律 1)**：
   - 锁定了所有工具必须返回未经处理的 `raw_bytes` 并直接派生哈希，切断了任何中间层伪造状态码或绕过真值的途径。

### 决算结论
`[事实] (Fact)`：
**D5（单一物理执行路径与全工具接入规则）所涉及的 HTTP 唯一链路证据、凭据隔离机制、RoE 门禁切入时序、以及五大工具接入铁律已完全证实并闭环，无任何残留技术歧义。**
**D5 状态正式转为：`FROZEN`。**


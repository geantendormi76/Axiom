# ADR 0011 — RoE 主机授权范围精确匹配铁律 (Host Scope Exact-Match Conformance Contract)

- **关联决策**：AD-07 (D7) — Real Authorized Target MVP Slice & Live Canary Boundary
  （`docs/adr/0007-live-canary-boundary.md`、`docs/adr/AXIOM-ARCHITECTURE-DECISIONS.md`）
- **类型**：D7 补充契约 (Supplementary Conformance Contract)，非对 D1–D7 v1.0-FROZEN 正文的修订
- **状态**：PROPOSED → ENFORCED (生产 `CanaryAuthorizationRecord` 与 `RoEEnforcementGate` 已落地)
- **基准日期**：2026-10-09

---

## 1. 背景与缺口 (Context & Gap)

AD-07 (D7) 准则 5（法律与平台规范一票否决制）要求网关层对越界资产实施前置拦截，但 D7
正文与判定矩阵在「主机作用域判定」一列描述的规格为「**严格主机名后缀匹配**」，且既有生产
实现 `CanaryAuthorizationRecord.is_valid_for()` 与 `RoEEnforcementGate.assert_allowed()` 的
主机范围检查**均基于 `host.endswith("." + root)` 的后缀自动授予子域权限**：

- `CanaryAuthorizationRecord.is_valid_for(host)` 在 `host` 以授权根域名结尾时即返回 `True`；
- `RoEEnforcementGate` 的运行时范围检查（`target_domain` / `included_subdomains`）同样使用
  `endswith` 后缀判定。

后果：一条仅授权根域名 `ikuai8.com` 的授权记录，会**隐式覆盖其全部子域名**（如
`api.ikuai8.com`、`cloud.ikuai8.com`），而无需在授权证据中显式列明。这与「授权范围必须明确、
可核验、不得扩大解释」的 Fail-Closed 底线相冲突，也违反 ADR 0011 前置契约精神：主域授权不
等同于全子域授权。

本 ADR 作为 D7 的**版本化补充契约**落档，正式确立主机授权范围的**精确匹配 (exact-match)** 语义
与显式子域名清单机制，不重写 D1–D7 既有决策正文，保持可追溯关联。

## 2. 决策 (Decision)

### 2.1 精确主机授权语义 (`CanaryAuthorizationRecord`)

- `target_domain` 为授权的**根主机**，默认只覆盖该主机的**精确匹配**。
- 新增可选字段 `authorized_subdomains: frozenset[str]`，为**显式授权的子域名清单**：
  - 缺失时默认为**空集合**，不隐式授权任何子域；
  - 每个条目必须是**完整的规范化主机名**，**禁止通配符**（如 `*.ikuai8.com`、`app.*`）；
  - 每个条目必须**严格归属授权根域下**（归一后以 `".<根>"` 结尾且不等于根域名本身）；
  - 清单的**类型、主机名语法、根域归属**由 `__post_init__` 在构造时严格校验，畸形值
    Fail-Closed 抛出 `ValueError`。
- `is_valid_for(host)` **仅当** `host` 精确等于 `target_domain`，或精确列入
  `authorized_subdomains` 时返回 `True`。**禁止以 `endswith` 后缀自动授予子域**；输入为
  无效主机名时返回 `False`。

### 2.2 运行时范围精确匹配 (`RoEEnforcementGate`)

- 运行时范围（`target_domain` / `included_subdomains`）**只做精确匹配**，不以 `endswith`
  后缀自动授予子域；规范化失败（无效主机名 / 通配符 / 非法字符）时 Fail-Closed 抛出
  `OutOfScopeError`。
- 对**外部（非本地回环）主机**，必须**同时**满足：
  1. 主机精确匹配 `scope.target_domain`，或精确列于 `scope.included_subdomains`（运行时范围）；
  2. 该主机由 `CanaryAuthorizationRecord` 明确覆盖（`is_valid_for` 为 `True`）。
- 即运行时范围与授权记录范围**取交集**：`included_subdomains` 只能**进一步收紧**，**不能
  扩大**授权记录授予的范围。任何不明确情况均 Fail-Closed。

### 2.3 主机名规范化 (Normalization)

- 统一规范化规则：**小写、去首尾空白、去除尾随点**；拒绝空格、非法字符、通配符与空主机名。
- 规范化为纯字符串运算，**不做 DNS 查询**，因此相似域名（`evil-ikuai8.com`、
  `ikuai8.com.evil.test`）、大小写差异、尾随点差异均在字符串层面被精确区分，不造成越界放行。

### 2.4 加载器契约 (`load_authorization_record`)

- 接受可选字段 `authorized_subdomains`；**缺失时默认为空集合**，不隐式授权子域。
- 其类型 / 格式 / 根域归属交由 `CanaryAuthorizationRecord.__post_init__` 严格校验，畸形值
  Fail-Closed 抛出 `ValueError`。
- 旧记录未提供该字段时保持空集合，**不隐式授权子域**，向后兼容。

## 3. 强制执行点 (Enforcement)

- 组件 `axiom.brain.scope._normalize_host()`：新增纯函数，负责主机名规范化与语法校验。
- 组件 `axiom.brain.scope.CanaryAuthorizationRecord`：新增 `authorized_subdomains` 字段与
  `__post_init__` 校验；重写 `is_valid_for()` 为精确匹配语义。
- 组件 `axiom.brain.scope.load_authorization_record()`：透传可选 `authorized_subdomains`。
- 组件 `axiom.brain.scope.RoEEnforcementGate.assert_allowed()`：步骤 1（运行时范围）改为
  精确匹配 + 规范化；步骤 4（授权记录覆盖）沿用精确匹配的 `is_valid_for()`。

单一实现点：不在 `HttpTransport`、`CurlToolAdapter` 或检测器中重复此业务规则。

## 4. 不变量与测试 (Invariants & Tests)

- `test_host_scope_exact_match_contract.py`（`python/tests/`）：根主机精确匹配、未授权子域
  拒绝、显式授权子域需运行时范围同时包含、运行时范围不能扩大授权记录、相似域名与根域外
  拒绝、大小写/尾随点规范化、无效主机名/通配符/畸形清单 Fail-Closed、运行时范围与授权范围
  取交集。
- `test_d6_live_canary_negative_contract.py`：受影响 fixture 已按新语义显式设置运行时子域
  范围或记录显式子域清单，原断言不变。
- `test_authorization_loader_contract.py`、`test_roe_enforcement_gate_contract.py`：根主机
  断言不受影响，继续覆盖有效期、READ_ONLY_CANARY 方法硬上限、engagement_type Fail-Closed
  与 excluded_paths 契约。

## 5. 影响 (Impact)

- 仅影响主机授权范围判定；原有 `READ_ONLY_CANARY` 只读硬上限（ADR 0009）、授权有效期窗口
  （ADR 0008）、engagement_type 白名单（ADR 0010）、排除路径、破坏性动作与本地回环策略
  保持不变。
- 依赖「后缀即子域」旧语义的调用方 / 测试 fixture 必须显式列出受量子域（列入
  `authorized_subdomains` 与 `included_subdomains`），否则 Fail-Closed 拒绝。
- 不修改 HTTP 传输层，不产生任何网络请求，不做 DNS 查询。

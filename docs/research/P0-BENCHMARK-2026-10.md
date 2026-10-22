# P0 基准与评分表（Juice Shop v20.3.0，2026-10-20）

> 目的：用**现成** OWASP 靶场验证 Axiom 的内容发现与检测能力，停止"感觉能打"。
> 靶场：OWASP Juice Shop **v20.3.0**（`juice-shop-20.3.0_node22_linux_x64.tgz`，md5 `29aefbb9d35ced2f3406abadbeeba959`）。
> 本地启动：`PORT=3000 node build/app`，仅回环访问。

---

## 1. 内容发现（P0-2）

### 配置

| 项 | 值 |
|---|---|
| 词表 | SecLists `raft-small-directories.txt`（20,115 行，commit `bdfc3d03`，MIT） |
| 快速路径 | `robots.txt`、`.git/config`、`swagger-ui.html`、`api`、`ftp`、`backup.zip` 等 20 条（先于词表） |
| 变体 | `.js.map`、脚本备份后缀（`~/.bak/.old/.orig/.save/.swp`）、目录残留、根级探针 |
| 基线 | 随机不存在路径（`/__axiom_discovery_baseline_<token>`） |
| 预算 | 400 次（发现评分） / 800 次（campaign 集成） |
| 速率 | 本地 0（生产必须 ≥1 rps） |

### 结果（400 次请求）

| 指标 | 值 |
|---|---|
| 候选 | 399 |
| 物理请求 | 400 |
| 命中 | **8** |
| 受保护端点（401/403） | 0 |
| WAF（406/429） | 0 |
| 预算耗尽 | 是（长词表只覆盖前 ~380 行） |

命中明细：

| 状态 | 路径 | 分类 | 价值 |
|---|---|---|---|
| 200 | `/robots.txt` | 配置 | **高**（暴露 `/ftp`） |
| 200 | `/ftp` | 目录列表 | **高** |
| 500 | `/api` | 应用错误（端点存在） | 中 |
| 301 | `/assets` | 目录重定向 | 中 |
| 301 | `/media` | 目录重定向 | 中 |
| 200 | `/video` | 静态 mp4（2.2MB） | 低（任务面应过滤） |
| 500 | `/profile`、`/redirect` | SPA 路由错误 | 低 |

### 已知路径召回（recall）

| 已知（公开、GET 可发现） | 发现 |
|---|---|
| `/robots.txt` | ✅ |
| `/ftp` | ✅ |
| `/api` | ✅（500，端点存在） |
| `/assets` | ✅（301） |
| `/api/Products`（深层 API） | ❌（目录词表不覆盖深层路由，属预期边界） |
| `/rest/admin/application-version` | ❌（同上） |

**Recall = 4/4（可被目录发现覆盖的已知项）**；深层 API 路由不在目录发现的能力范围内。

### 软 404 对照（误报控制）

| 路径 | 实际 | 判定 |
|---|---|---|
| `/.git/config` | 200，9984B（SPA 兜底，与基线一致） | ✅ 正确排除 |
| `/swagger-ui.html` | 同上 | ✅ 正确排除 |
| `/actuator/health` | 同上 | ✅ 正确排除 |
| `/missing-page` | 同上 | ✅ 正确排除 |

**结论**：P0-2 可用；软 404 零误报；静态视频需在任务面按 content-type 过滤（campaign 已实现）。

---

## 2. 已知漏洞检测（P0-1 初步）

### 2.1 SQLi：修复前 FN → 修复后回归通过

Juice Shop 的 `/rest/products/search?q=` 是官方已知 SQLi。用 Axiom 单一出口实测差分：

| 请求 | 状态 | 字节 | 返回商品数 |
|---|---|---|---|
| `q=test` | 200 | 744 | 1 |
| `q=apple` | 200 | 1,617 | 3 |
| `q='))--` | **200** | **34,254** | **56**（全量泄露） |
| `q=' OR 1=1--` | 500 | 942 | 0 |
| `q=%' UNION SELECT 1--` | 500 | 982 | 0 |

> `'))--` 闭合原查询并注释尾部，返回全部 56 个商品 —— **确凿 SQLi**。

Axiom SQLi 算子运行结果：

| 指标 | 值 |
|---|---|
| 请求 | 218 |
| 命中 | **0** |
| 预算耗尽 | 否 |
| 判定 | **False Negative** |

`[INFERRED]` 原因：算子的闭合/注释载荷集不覆盖 `'))--` 这一 SQLite 常见闭合；判定依赖错误签名/时间，而该注入点的证据是**返回集体量差**（1 条 vs 56 条）。

**修复（P1，已完成）**：借 sqlmap 的闭合/注释载荷思路（方法层，不抄代码）+ 新增"返回集体量差分"轴：

- 载荷集：`'))-- `、`'))#`、`"))-- `、`')-- `、`'-- `、`"`、`\` 等 13 条闭合/注释组合；
- 判定：基线与注入均 2xx；条目数 ≥ 基线+2（且 ≥3）或字节数 ≥ max(基线×1.5, 基线+800)；
  再从注入响应中提取"基线不存在的稳定字符串"作为复验标记；
- 顺序：体量轴先于重型算子执行（~2–14 请求），命中即跳过，避免预算被吃光；
- 复验：沿用 `response_marker` + Fresh 双盲重放。

**回归结果（同一用例）**：

| 指标 | 值 |
|---|---|
| 请求 | **2**（基线 + `'))-- `） |
| 命中 | **1** |
| 判定 | `CONFIRMED / HIGH`，`detector_type=volume_diff` |
| 复验 | `is_reproduced=True` |

产物：`artifacts/benchmarks/juice-shop-20.3.0/sqli-recall/BOUNTY-SUBMISSION.md`。

### 2.2 未授权访问：正确不误报（负控）

| 目标 | 性质 | Axiom 结果 |
|---|---|---|
| `/api/Products` | 公开商品 API（设计如此） | 2 次请求，**0 发现**（正确） |

### 2.3 XSS：未评分

`[UNKNOWN]` Juice Shop 的 XSS 主要是客户端（Angular/DOM），当前无浏览器渲染能力；
服务端反射型不构成其挑战。需 P2 的 Playwright/HAR 才能评分。

---

## 3. Campaign 集成（本地靶场）

| 指标 | 值 |
|---|---|
| 内容发现请求 | 800 |
| 发现命中 | 8 |
| 任务数 | 6（按价值排序，静态视频已过滤） |
| 检测请求 | 131 |
| CONFIRMED | 0（预期：命中页面无可测参数，未触及 SQLi 深层路由） |
| WAF | 0 |

产物：`artifacts/benchmarks/juice-shop-20.3.0/{discovery,campaign,sqli-recall,unauth-negative}/`。

---

## 4. 评分表（当前能力）

| 能力 | 基准 | 指标 | 结果 | 判定 |
|---|---|---|---|---|
| 内容发现（目录/配置/备份） | Juice Shop | 可发现已知项 recall | 4/4 | ✅ 可用 |
| 软 404 误报 | Juice Shop | 误报数 | 0 | ✅ |
| 未授权访问（负控） | Juice Shop `/api/Products` | 误报数 | 0 | ✅ |
| SQLi（错误/时间/闭合物量差分） | Juice Shop `/rest/products/search` | 已知漏洞命中 | **1/1（2 探测）** | ✅ 修复并回归通过 |
| XSS（服务端反射） | Juice Shop | — | 未评分 | `[UNKNOWN]`（需浏览器） |
| XSS（客户端/DOM） | Juice Shop | — | 未评分 | `[UNKNOWN]`（需 P2） |

---

## 5. 结论与下一步

1. **P0-2 达标**：内容发现可用于真实目标（GET-only、软 404 零误报、预算/速率可控）。
   生产建议：`--max-requests 300`、`--rate-limit 1.0`、先跑快速路径再跑词表。
2. **P0-1 暴露并修复了真实召回缺口**：SQLi 从 0/1 提升到 1/1（2 探测、Fresh 确认）。
   基准的作用就是把"感觉能打"变成"可验证能打"。
3. **已固化回归**：`python/tests/test_sqli_volume_diff_contract.py`（体量差分命中、负控、预算）。
4. **下一步**：
   - 按参数拆任务（让 6 参数页面的 XSS/SQLi 不再共享预算）；
   - XSS 评分需要 Playwright/HAR（客户端/DOM XSS）；
   - 把内容发现命中（备份/`.git`）接入提交包叙事（信息泄露类）。

---

## 6. 复现命令

```bash
# 靶场（一次性）
cd /tmp && curl -L -o juice.tgz \
  https://github.com/juice-shop/juice-shop/releases/download/v20.3.0/juice-shop-20.3.0_node22_linux_x64.tgz
mkdir juice-shop && tar -xzf juice.tgz -C juice-shop --strip-components=1
cd juice-shop && PORT=3000 node build/app

# 内容发现
uv run --project python python python/scripts/recon_discover.py \
  --base-url http://127.0.0.1:3000 --target-domain 127.0.0.1 \
  --wordlist third_party/seclists/Discovery/Web-Content/raft-small-directories.txt \
  --out-dir artifacts/benchmarks/juice-shop-20.3.0/discovery \
  --max-requests 400 --rate-limit 0 --max-concurrency 6 --timeout 5
```

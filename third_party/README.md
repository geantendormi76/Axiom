# third_party — 外部资产（数据/词表/模板/靶场）

本目录**只放数据类资产**（词表、YAML 模板、payload 集、靶场 compose），不放需要自己发 HTTP 的引擎二进制。

## 每个资产必须包含

```
third_party/<name>/
├── PIN            # repo URL + tag/commit + 引入日期
├── LICENSE        # 上游许可证原文（或 COPYING）
└── README.md      # 用途 / Axiom 内的消费点 / 许可证结论
```

## 引入检查单

- [ ] 上游 tag/commit 已固定（禁止跟踪 main）
- [ ] LICENSE 已复制，且 `THIRD_PARTY_NOTICES.md` 已登记
- [ ] GPL/AGPL：只允许作为**方法论**，代码不得进入 `axiom/`
- [ ] 数据资产不得被当作"已验证证据"；命中仍需 Fresh 复验
- [ ] 体积可控（词表/模板按需裁剪，禁止整仓搬运）

## 允许的候选（见 ADR 0015 与 docs/research/2026-10-REFACTOR-ROADMAP.md）

| 资产 | 层 | 用途 |
|---|---|---|
| SecLists | B | 内容发现词表 |
| PayloadsAllTheThings | B | 各族 payload 参考 |
| nuclei-templates (v10.5.0) | B | CVE/配置/暴露检查（YAML） |
| Juice Shop v20.2.0 | B | 本地基准靶场 |
| OWASP BenchmarkJava | B | TP/FP/FN 评分 |
| Vulhub | B | CVE 复现靶场 |

# Aimy → Axiom 迁移第三方来源与许可证归档 (AIMY-MIGRATION-LICENSE)

本文件记录从上游 **Aimy** 仓库迁入 Axiom 的静态技能 (SKILL_PROMPT) 与静态知识
(KNOWLEDGE) 资产的来源与许可证 provenance。本轮为静态资产首次落位，未改写任何
原始内容 (EXACT_PORT)，因此上游版权与 MIT 许可证必须随资产保留并在本归档中备案。

## 1. 上游仓库信息

| 字段 | 值 |
| --- | --- |
| 仓库 | https://github.com/Prohao42/aimy-skill.git |
| 分支 (上游基线) | refs/heads/main |
| 迁移 commit (Source of Truth) | `2f68e36ce6ee7860876dd034574f5dbefcb8c8d0` |
| 树对象 (source_tree) | `856f7d209639f58a018009df6f03fe9b75f89b78` |
| 许可证 (上游基线) | **MIT** |
| 上游版权 | Copyright (c) 2026 **yangdada863** |

## 2. 上游原始 MIT 许可证文本

```
MIT License

Copyright (c) 2026 yangdada863

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## 3. 迁移资产清单 (本轮 A3)

所有资产均以 `EXACT_PORT` 模式迁入，内容字节级不变，许可证 provenance 统一为
`Aimy MIT (Copyright (c) 2026 yangdada863)`。逐条 provenance 见
`docs/ai/AIMY-MIGRATION-PROVENANCE.jsonl`。

- SKILL_PROMPT: 24 份 `SKILL.md` (落位 `.agents/skills/<name>/SKILL.md`, 由
  `axiom.skills` 技能注册表统一发现)
- KNOWLEDGE: 7 份 (1 份 `knowledge_graph.py` + 6 份 payload seed `*.yml`)

## 4. 归档规则

- 不删除上游版权标识; 不将上游内容伪造成 Axiom 原生内容。
- 本轮迁移的 SKILL.md / payload yml / knowledge_graph.py 原始文件中未内嵌独立
  许可证字段, 故统一由本归档承担第三方来源与许可证备案职责。
- 后续原子动作若对已迁移资产做 CONTRACTED_ADAPTATION, 须在本文件中追加适配说明与
  新的 provenance 记录, 并保持上游 MIT provenance 不被覆盖。

# Third-Party Notices

本文件登记所有引入的外部资产（数据/词表/模板/靶场）及其许可证。
引入前请先在 `third_party/<name>/` 放置 `PIN` 与 `LICENSE`，再在此登记。

| 资产 | 版本/tag | 来源 | 许可证 | 引入日期 | 消费点 |
|---|---|---|---|---|---|
| SecLists (raft-small-directories.txt) | commit bdfc3d03 | https://github.com/danielmiessler/SecLists | MIT | 2026-10-20 | content discovery wordlist |
| SecLists (burp-parameter-names.txt) | commit bdfc3d03 | https://github.com/danielmiessler/SecLists | MIT | 2026-10-21 | parameter mining wordlist |

> 规则见 ADR 0015：GPL/AGPL 代码不进入 `axiom/`；外部引擎不得作为第二物理出口。

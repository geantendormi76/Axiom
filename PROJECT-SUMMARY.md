# Axiom 项目总结

Axiom 是面向授权 Web 安全审计（Bug Bounty/SRC）的低噪声、可复现、证据链闭合的多语言流水线（Python 主线，Rust/TS 预留边界）。核心为「资产发现→有界爬取→JS 存证→任务生成→检测→双盲复验→晋级→报告投影」主链。检测覆盖 XSS/SQLi/SSTI/CMDi/LFI/SSRF/NoSQLi/CORS/XXE 等族。三大安全不变量：①单一物理出口，所有出网仅经 HttpTransport→CurlToolAdapter（原生 curl 子进程），逐跳门禁重定向、凭据经 -K 配置文件注入，杜绝 requests/裸 subprocess 旁路；②Fail-Closed 授权门禁 RoEEnforcementGate，精确主机名匹配禁通配、READ_ONLY_CANARY 只读上限、破坏性动作硬拦截、授权窗口校验；③双盲复验算法，检测信号经 ProofAxis（marker/时间下限）由 FreshSandboxVerifier 独立重放，仅物理凿穿才经 PromotionGate 单一晋级边跃迁为 CONFIRMED，否则 NEEDS_VALIDATION，产物仅生成人工终审草稿、绝不自动提交。

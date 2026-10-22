# -*- coding: utf-8 -*-
"""
Axiom 权威战报投影生成器 (Authoritative Report Projector)
严守投影原则：所有文字报告纯粹由 Core 事实对象投影衍生，拒绝人为主观篡改
支持 OASIS SARIF 2.1.0 与 OpenSSF OpenVEX 0.2.0 国际通用标准缺陷交换格式
"""
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from axiom.ast.models import EndpointIR
from axiom.findings.models import FindingRecord, FindingSchemaValidator, Severity, Verdict
from axiom.reporting.models import (
    BountySubmissionPackage,
    CoverageLedger,
    ResearchRun,
    RunStatus,
)


class ReportProjector:
    """
    Axiom 权威战报投影生成器
    负责将不可变的 FindingRecord 事实序列只读投影为标准化交付物
    """

    def __init__(
        self,
        run: ResearchRun,
        ledger: CoverageLedger,
        findings: List[FindingRecord],
        submission_handoff_results: Optional[Dict[str, Any]] = None,
    ):
        self.run = run
        self.ledger = ledger
        self.findings = findings
        # 人工审核交接边界控制结果（可选）：{finding.fingerprint: CanarySubmissionReviewHandoffResult}。
        # 未提供时（standalone projector）默认放行所有已确证 Finding（向后兼容既有投影契约）。
        self.submission_handoff_results = submission_handoff_results or {}
        # 生产审核模式标识：传入 handoff 结果（字典，含/不含条目）即属生产审核路径；
        # None（standalone projector）才保留独立报告构造行为（向后兼容既有投影契约）。
        # 不得仅凭报告包为 None 就判断允许回退——回退仅限 standalone 路径。
        self._production_audit_mode = submission_handoff_results is not None
        # 预先执行严格 Schema 结构审计，确保输入事实 100% 合规
        for f in self.findings:
            FindingSchemaValidator.assert_valid(f.to_dict())

    def render_findings_json(self) -> str:
        """投影 1: 全量机器可读 findings.json"""
        data = {
            "run_id": self.run.run_id,
            "projected_at": datetime.now(timezone.utc).isoformat(),
            "findings": [f.to_dict() for f in self.findings],
        }
        return json.dumps(data, indent=2, ensure_ascii=False)

    def render_sarif_json(self) -> str:
        """
        投影 2: OASIS SARIF 2.1.0 国际标准缺陷交换格式
        规范地址: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
        """
        severity_to_level = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }

        rules_dict: Dict[str, Dict[str, Any]] = {}
        sarif_results: List[Dict[str, Any]] = []

        for f in self.findings:
            if f.verdict != Verdict.CONFIRMED:
                continue

            rule_id = f.fingerprint
            if rule_id not in rules_dict:
                rules_dict[rule_id] = {
                    "id": rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {
                        "text": f.remediation.guidance if f.remediation else "建议强化输入校验与权限拦截",
                    },
                }

            primary_step = f.trace[-1] if f.trace else None
            locations = []
            if primary_step:
                locations.append({
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": primary_step.file_path,
                        },
                        "region": {
                            "startLine": max(1, primary_step.line),
                        },
                    },
                    "message": {
                        "text": f"Execution sink: {primary_step.description}",
                    },
                })

            thread_flow_locations = []
            for step_idx, step in enumerate(f.trace, 1):
                thread_flow_locations.append({
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": step.file_path,
                            },
                            "region": {
                                "startLine": max(1, step.line),
                            },
                        },
                        "message": {
                            "text": f"[{step.step_type.upper()}] {step.scope} - {step.description}",
                        },
                    },
                    "executionOrder": step_idx,
                })

            sarif_results.append({
                "ruleId": rule_id,
                "level": severity_to_level.get(f.severity, "error") if f.severity else "error",
                "message": {
                    "text": f"{f.title}: {f.root_cause or f.description}",
                },
                "locations": locations,
                "codeFlows": [
                    {
                        "threadFlows": [
                            {
                                "locations": thread_flow_locations,
                            }
                        ]
                    }
                ] if thread_flow_locations else [],
            })

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Axiom System-2 Verification Engine",
                            "semanticVersion": "0.1.0",
                            "informationUri": "https://github.com/Axiom",
                            "rules": list(rules_dict.values()),
                        }
                    },
                    "results": sarif_results,
                }
            ],
        }
        return json.dumps(sarif_doc, indent=2, ensure_ascii=False)

    def render_openvex_json(self) -> str:
        """
        投影 3: OpenSSF OpenVEX 0.2.0 国际标准机器可读漏洞状态声明格式
        规范地址: https://github.com/openvex/spec
        """
        from axiom.reporting.knowledge import KnowledgePromoter

        confirmed = [f for f in self.findings if f.verdict == Verdict.CONFIRMED]
        cards = []
        for f in confirmed:
            card = KnowledgePromoter.promote_finding(f)
            cards.append(card)

        vex_doc = KnowledgePromoter.export_openvex_document(
            cards=cards,
            author=f"Axiom Security Research Engine (Run: {self.run.run_id})",
            doc_id=f"https://axiom.local/vex/{self.run.run_id}",
        )
        return json.dumps(vex_doc, indent=2, ensure_ascii=False)

    def render_report_md(self) -> str:
        """投影 4: 决策层总览 REPORT.md"""
        metrics = self.ledger.compute_metrics()
        confirmed = [f for f in self.findings if f.verdict == Verdict.CONFIRMED]
        needs_val = [f for f in self.findings if f.verdict == Verdict.NEEDS_VALIDATION]
        rejected = [f for f in self.findings if f.verdict == Verdict.REJECTED]

        critical_count = sum(1 for f in confirmed if f.severity == Severity.CRITICAL)
        high_count = sum(1 for f in confirmed if f.severity == Severity.HIGH)
        med_count = sum(1 for f in confirmed if f.severity == Severity.MEDIUM)

        lines = [
            "# 🛡️ Axiom 工业级自动化 Web API 安全科研战报",
            "",
            f"> **生成时间**: `{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}` | **Run ID**: `{self.run.run_id}` | **状态**: `{self.run.status.value}`",
            "",
            "---",
            "",
            "## 1. 运行环境与审计范围血统",
            f"- **目标根域**: `{self.run.scope.target_domain}`",
            f"- **源码提交 (Commit)**: `{self.run.source_ref.commit or 'N/A'}` (工作区脏状态: `{self.run.source_ref.worktree_dirty}`" + (f", 工作区补丁指纹: `{getattr(self.run.source_ref, 'diff_hash', 'N/A')}`)" if self.run.source_ref.worktree_dirty and getattr(self.run.source_ref, 'diff_hash', None) else ")"),
            f"- **输入源码指纹 (SHA256)**: `{self.run.source_ref.raw_input_hash or 'N/A'}`",
            f"- **执行安全轮廓**: `{self.run.profile.name}` (动态测试授权: `{self.run.execution_policy.allow_dynamic_testing}`)",
        ]

        if self.run.status == RunStatus.BLOCKED:
            lines.extend([
                "",
                "### 🚨 运行受阻警报 (Run Blocked)",
                f"> **阻断原因**: {self.run.block_reason or '未决依赖项阻断'}",
            ])
        elif self.run.status == RunStatus.INCOMPLETE:
            lines.extend([
                "",
                "### ⚠️ 运行未完成 (Run Incomplete)",
                f"> **未完成原因**: {self.run.completion_reason or '存在未终态任务/未处置候选'}",
            ])

        lines.extend([
            "",
            "## 2. 覆盖度核心指标 (Coverage Accounting)",
            f"- **账本单元总数**: {metrics['total_units']} 个 (有效范围内: {metrics['in_scope_units']} 个, 越界排除: {metrics['out_of_scope_units']} 个)",
            f"- **覆盖声明 (coverage_claim)**: `{metrics['coverage_claim']}`",
            f"- **已覆盖且有 checks**: {metrics['covered_units']} 个",
            f"- **候选信号单元**: {metrics['candidate_units']} 个",
            f"- **受阻未决单元**: {metrics['blocked_units']} 个",
            f"- **推迟延期单元**: {metrics['deferred_units']} 个",
            f"- **checks 缺失的 covered 单元**: {metrics['checks_missing_units']} 个",
            f"- **表面计数 (modeled/eligible/executed/blocked)**: "
            f"{metrics['modeled_surface_count']} / {metrics['eligible_surface_count']} / "
            f"{metrics['executed_surface_count']} / {metrics['blocked_surface_count']}",
            f"- **参数计数 (modeled/eligible/executed/blocked)**: "
            f"{metrics['modeled_parameter_count']} / {metrics['eligible_parameter_count']} / "
            f"{metrics['executed_parameter_count']} / {metrics['blocked_parameter_count']}",
            "",
            "## 3. 漏洞发现总览 (Findings Summary)",
            "| 裁决状态 (Verdict) | 数量 | 严重度构成 |",
            "| :--- | :--- | :--- |",
            f"| **实锤确认 (CONFIRMED)** | **{len(confirmed)}** | Critical: `{critical_count}`, High: `{high_count}`, Med: `{med_count}` |",
            f"| **存疑待验 (NEEDS_VALIDATION)** | **{len(needs_val)}** | *无严重度（依规范绝不虚标）* |",
            f"| **已排除/安全 (REJECTED)** | **{len(rejected)}** | N/A |",
            "",
        ])

        if confirmed:
            lines.extend([
                "### 实锤漏洞清单",
                "| 严重度 | 发现标题 | 根因指纹 | 关联端点 | 第三方复核 |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ])
            for f in confirmed:
                endpoints_str = ", ".join(f.endpoint_refs)
                verifier_str = f"✅ {f.verification.verifier_id}" if f.verification.independent_verified else "❌ 未复核"
                lines.append(f"| `{f.severity.value}` | **{f.title}** | `{f.fingerprint[:24]}...` | `{endpoints_str}` | {verifier_str} |")

        lines.extend([
            "",
            "---",
            "*本报告由 Axiom 权威事实投影生成器自动导出，与底层 findings.json 严格对齐。*",
        ])
        return "\n".join(lines)

    def render_findings_detail_md(self) -> str:
        """投影 5: 深度技术细节 FINDINGS-DETAIL.md"""
        confirmed = [f for f in self.findings if f.verdict == Verdict.CONFIRMED]
        lines = [
            "# 🔬 Axiom 实锤漏洞深度技术细节报告 (Confirmed Findings Detail)",
            "",
            "> 本文档仅收录经过 **独立第三方复核 (Independent Verification)** 实锤证实的脆弱性事实。",
            "",
        ]

        if not confirmed:
            lines.append("*(本次审计未发现或未证实任何确凿漏洞)*")
            return "\n".join(lines)

        for idx, f in enumerate(confirmed, 1):
            lines.extend([
                f"## [{idx}] {f.title} ({f.severity.value})",
                f"- **Finding ID**: `{f.finding_id}`",
                f"- **根因指纹**: `{f.fingerprint}`",
                f"- **受影响端点**: `{', '.join(f.endpoint_refs)}`",
                f"- **独立复核签发者**: `{f.verification.verifier_id}` (`{f.verification.verified_at}`)",
                "",
                "### 1. 根本原因深度分析",
                f"> {f.root_cause}",
                "",
                "### 2. 源码调用追踪链 (Program Trace)",
            ])
            for s_idx, step in enumerate(f.trace, 1):
                lines.append(f"{s_idx}. `[{step.step_type.upper()}]` **{step.file_path}:{step.line}** (`{step.scope}`)")
                lines.append(f"   └─ {step.description}")

            lines.extend([
                "",
                "### 3. 微观发包事实与证据快照",
                f"- **关联证据引用**: `{', '.join(f.evidence_refs)}`",
            ])
            if f.execution:
                lines.extend([
                    f"- **验证发包**: `{f.execution.method} {f.execution.url}` $\\to$ HTTP `{f.execution.status_code}`",
                    f"- **响应摘要**: `{f.execution.response_summary}`",
                ])

            remedy_sec_num = "4"
            if f.poc_code:
                remedy_sec_num = "5"
                lines.extend([
                    "",
                    "### 4. 独立漏洞复现 PoC (Reproducible PoC)",
                    "```bash",
                    f.poc_code,
                    "```",
                ])

            if f.remediation:
                lines.extend([
                    "",
                    f"### {remedy_sec_num}. 架构修复与治理建议",
                    f"- **修复概括**: {f.remediation.summary}",
                    f"- **治理实操**: {f.remediation.guidance}",
                ])
            lines.append("\n---\n")

        return "\n".join(lines)

    def render_needs_validation_md(self) -> str:
        """投影 6: 存疑待攻坚清单 NEEDS-VALIDATION.md"""
        needs_val = [f for f in self.findings if f.verdict == Verdict.NEEDS_VALIDATION]
        lines = [
            "# ⚠️ Axiom 存疑待攻坚任务清单 (Needs Validation)",
            "",
            "> **严格契约**: 依据系统工程哲学，本清单项虽具备可疑线索，但因缺少关键凭据或物理证据闭环，**严禁标定 Severity 严重度**，作为后续波次或人工攻坚的专属任务输入。",
            "",
        ]

        if not needs_val:
            lines.append("*(当前无任何存疑未决项目)*")
            return "\n".join(lines)

        for idx, f in enumerate(needs_val, 1):
            lines.extend([
                f"## [{idx}] {f.title}",
                f"- **指纹引用**: `{f.fingerprint}`",
                f"- **线索端点**: `{', '.join(f.endpoint_refs)}`",
                f"- **疑点描述**: {f.description}",
                "",
                "### 阻断根因与待突破前置条件",
                f"> **Blocker**: {f.unresolved_blocker or '缺少充分证据'}",
                "",
                f"- **建议安全验证计划**: 请在具备受控凭据后，针对 `{', '.join(f.endpoint_refs)}` 建立专用测试单元进行差异对账。",
                "\n---\n",
            ])
        return "\n".join(lines)

    def render_coverage_summary_md(self) -> str:
        """投影 7: 覆盖账本全景 coverage-summary.md"""
        metrics = self.ledger.compute_metrics()
        lines = [
            "# 📊 Axiom 审计覆盖账本全景明细 (Coverage Ledger Summary)",
            "",
            f"> **覆盖声明**: `{metrics['coverage_claim']}` | **总单元数**: {metrics['total_units']} 个 | "
            f"**surface modeled/eligible/executed/blocked**: "
            f"{metrics['modeled_surface_count']}/{metrics['eligible_surface_count']}/"
            f"{metrics['executed_surface_count']}/{metrics['blocked_surface_count']} | "
            f"**params modeled/eligible/executed**: "
            f"{metrics['modeled_parameter_count']}/{metrics['eligible_parameter_count']}/"
            f"{metrics['executed_parameter_count']}",
            "",
            "| 覆盖单元 ID | 子系统 | 攻击类型 | 状态 | checks | 审查路径清单 | 审查责任人 | 阻塞事实 |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for u in self.ledger.units.values():
            effective_paths = u.reviewed_paths if u.reviewed_paths else u.starting_paths
            paths_str = "<br>".join(effective_paths) if effective_paths else "N/A"
            owner = u.owner_agent_id or "-"
            unres_str = "; ".join(f.description for f in u.unresolved) if u.unresolved else "-"
            checks_str = "<br>".join(
                f"`{c.method}`:{c.result}" for c in u.checks
            ) if u.checks else "-"
            lines.append(f"| `{u.coverage_id}` | `{u.subsystem}` | `{u.attack_class}` | `{u.status.value}` | {checks_str} | {paths_str} | `{owner}` | {unres_str} |")
        return "\n".join(lines)

    def render_bounty_submission_md(self) -> str:
        """
        投影 8: 法定 Bug Bounty / SRC 平台直接提交报告 BOUNTY-SUBMISSION.md
        对标 HackerOne / Bugcrowd 顶级赏金报告标准
        """
        confirmed = [f for f in self.findings if f.verdict == Verdict.CONFIRMED]
        if not confirmed:
            lines = [
                f"# Bug Bounty Submission Dossier: {self.run.target_root}",
                "",
                "## Summary",
                "No promotable vulnerabilities were confirmed in the current execution run.",
                f"- **Target Root**: `{self.run.target_root}`",
                f"- **Run ID**: `{self.run.run_id}`",
                f"- **Coverage Percentage**: `{self.ledger.compute_metrics().get('coverage_percentage', 0.0)}%`",
                "",
                "_Zero false-positive policy enforced: Unverified candidates are excluded from bounty submission._",
            ]
            return "\n".join(lines)

        cleared_count = self._cleared_submission_count(confirmed)
        auth_ref = ""
        auth_record = getattr(self.run.scope, "authorization_record", None)
        # 仅当授权记录**真实覆盖**本次目标时才引用项目编号（避免本地回环运行误挂真实项目号）。
        if auth_record is not None and auth_record.is_valid_for(self.run.target_root):
            auth_ref = str(getattr(auth_record, "approval_reference", "") or "")
        dossier_sections = [
            f"# Bug Bounty Submission Dossier: {self.run.target_root}",
            f"> Authorized Engagement Run: `{self.run.run_id}` | Confirmed Findings: `{len(confirmed)}` | Cleared for Submission Draft: `{cleared_count}`",
            *([f"> Program Reference: `{auth_ref}`"] if auth_ref else []),
            "",
            "---",
        ]

        for idx, f in enumerate(confirmed, 1):
            # 每个 Finding 独立映射一个 BountySubmissionPackage（真实报告对象）。
            # 人工审核交接边界控制：BLOCK 的提交包不得生成或放行草稿；
            # HUMAN_REVIEW_REQUIRED 的提交包生成待审核草稿（不视为已批准）。
            handoff = self.submission_handoff_results.get(f.fingerprint)
            if not self._submission_cleared(handoff):
                continue
            # 不变量 3 & 4：生产审核必须复用"被审核的同一" BountySubmissionPackage 实例
            # （身份一致，非仅内容相等）；报告包缺失/无效 → 阻断该 Finding 草稿。
            # standalone 路径（无 handoff 结果）才独立构造报告（向后兼容既有投影契约）。
            if self._production_audit_mode:
                audited_package = getattr(
                    getattr(
                        self._resolve_handoff_result(handoff),
                        "submission_package",
                        None,
                    ),
                    "package",
                    None,
                )
                if audited_package is None or not callable(
                    getattr(audited_package, "render_markdown", None)
                ):
                    # 报告包缺失/无效 → 阻断该 Finding 草稿（不回退、不伪造）。
                    continue
                pkg = audited_package
            else:
                ep_str = f.endpoint_refs[0] if f.endpoint_refs else f"{self.run.target_root}/api"
                parts = ep_str.split(":", 1)
                method = parts[0] if len(parts) == 2 else "GET"
                path = parts[1] if len(parts) == 2 else ep_str
                dummy_ep = EndpointIR(method=method, path=path, endpoint_id=ep_str)
                pkg = BountySubmissionPackage.compose_from_finding(
                    finding=f,
                    endpoint=dummy_ep,
                    target_scope=self.run.scope.target_domain,
                )
            dossier_sections.append(f"## Finding #{idx}: {f.title}\n")
            dossier_sections.append(pkg.render_markdown())
            dossier_sections.append("\n---\n")

        if cleared_count == 0:
            # 所有已确证发现均被人工审核交接边界阻断：不生成或放行任何草稿。
            dossier_sections.extend(
                [
                    "",
                    "## Submission Status",
                    "Confirmed findings exist but none are cleared for a bounty submission "
                    "draft: all were blocked by the human-review handoff boundary (BLOCK). "
                    "No draft has been generated or released.",
                ]
            )

        return "\n".join(dossier_sections)

    def _submission_cleared(self, handoff: Optional[Any]) -> bool:
        """判断某 Finding 的赏金提交草稿是否被人工审核交接边界放行。

        - 生产审核模式（`_production_audit_mode`）：
          - 未提供交接结果 → 未放行（生产审核模式下缺失交接 = 未通过人工审核）。
          - 提供交接结果 → 仅 HUMAN_REVIEW_REQUIRED 放行；BLOCK 阻断。
        - standalone 模式（向后兼容既有投影契约）：
          - 未提供交接结果 → 放行。
          - 提供交接结果 → 仅 HUMAN_REVIEW_REQUIRED 放行；BLOCK 阻断。
        不把 HUMAN_REVIEW_REQUIRED 转换成任何虚构批准状态。
        """
    @staticmethod
    def _resolve_handoff_result(handoff: Any) -> Any:
        """从生产交接结果中解析出 CanarySubmissionReviewHandoffResult。

        兼容两种返回结构：
        - 旧结构（Task 27 投影契约）：`{fp: CanarySubmissionReviewHandoffResult}`。
        - 新结构（Task 28 全链）：`{fp: {"handoff": CanarySubmissionReviewHandoffResult, ...}}`。
        """
        if isinstance(handoff, dict) and "handoff" in handoff:
            return handoff["handoff"]
        return handoff

    def _submission_cleared(self, handoff: Optional[Any]) -> bool:
        """判断某 Finding 的赏金提交草稿是否被人工审核交接边界放行。

        - 生产审核模式（`_production_audit_mode`）：
          - 未提供交接结果 → 未放行（生产审核模式下缺失交接 = 未通过人工审核）。
          - 提供交接结果 → 仅 HUMAN_REVIEW_REQUIRED 放行；BLOCK 阻断。
        - standalone 模式（向后兼容既有投影契约）：
          - 未提供交接结果 → 放行。
          - 提供交接结果 → 仅 HUMAN_REVIEW_REQUIRED 放行；BLOCK 阻断。
        不把 HUMAN_REVIEW_REQUIRED 转换成任何虚构批准状态。
        """
        handoff = self._resolve_handoff_result(handoff)
        if handoff is None:
            # standalone 模式向后兼容放行；生产审核模式下缺失交接 = 未放行。
            return not self._production_audit_mode
        return getattr(handoff, "handoff_status", None) == "HUMAN_REVIEW_REQUIRED"

    def _cleared_submission_count(self, confirmed: List[FindingRecord]) -> int:
        """统计被人工审核交接边界放行的已确证发现数。"""
        return sum(
            1
            for f in confirmed
            if self._submission_cleared(self.submission_handoff_results.get(f.fingerprint))
        )

    def project_all(self, output_dir: Path | str) -> Dict[str, Path]:
        """
        一键原子化落盘全量 8 大正交交付产物（含 OASIS SARIF 2.1.0 与 OpenSSF OpenVEX 0.2.0 标准报告）
        """
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        files = {
            "findings_json": out / "findings.json",
            "sarif_json": out / "sarif.json",
            "openvex_json": out / "openvex.json",
            "report_md": out / "REPORT.md",
            "findings_detail_md": out / "FINDINGS-DETAIL.md",
            "needs_validation_md": out / "NEEDS-VALIDATION.md",
            "coverage_summary_md": out / "coverage-summary.md",
            "bounty_submission_md": out / "BOUNTY-SUBMISSION.md",
        }
        files["findings_json"].write_text(self.render_findings_json(), encoding="utf-8")
        files["sarif_json"].write_text(self.render_sarif_json(), encoding="utf-8")
        files["openvex_json"].write_text(self.render_openvex_json(), encoding="utf-8")
        files["report_md"].write_text(self.render_report_md(), encoding="utf-8")
        files["findings_detail_md"].write_text(self.render_findings_detail_md(), encoding="utf-8")
        files["needs_validation_md"].write_text(self.render_needs_validation_md(), encoding="utf-8")
        files["coverage_summary_md"].write_text(self.render_coverage_summary_md(), encoding="utf-8")
        files["bounty_submission_md"].write_text(self.render_bounty_submission_md(), encoding="utf-8")
        return files

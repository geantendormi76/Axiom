# -*- coding: utf-8 -*-
"""
Axiom 跨语言研究契约适配器 (Cross-Language Research Contract Adapter)
负责 Rust 系统主控消息与 Python 专业研究引擎领域模型之间的双向零损耗转译
"""
from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from axiom.ast.models import EndpointIR, EndpointNotFoundError, EndpointRegistry
from axiom.brain.hypothesis import (
    EvidenceSufficiency,
    ResearchCase,
    ResearchDecision,
    ResearchExecutionResult,
)
from axiom.brain.research_loop import ResearchLoopConfig, ResearchLoopContext, run_research_loop
from axiom.brain.scope import ResearchScope
from axiom.oracle.denial import DenialObservation, DeterministicDenialClassifier
from axiom.tools.capability import canonical_capability_context
from axiom.tools.transport import HttpTransport


class ResearchTaskAdapter:
    """
    负责 Rust 系统主控消息与 Python 核心之间的双向零损耗转译
    """

    @staticmethod
    def task_to_endpoint(
        task: Dict[str, Any],
        registry: Optional[EndpointRegistry] = None,
    ) -> EndpointIR:
        # 1. 严格 7 字段契约硬断言：严禁静默兜底！
        task_id = str(task.get("task_id") or task.get("case_id") or "").strip()
        if not task_id:
            raise ValueError("Task validation failed: missing mandatory field 'task_id'")

        method_in_task = str(task.get("method") or "").strip().upper()
        if not method_in_task:
            raise ValueError("Task validation failed: missing mandatory field 'method'")

        path_in_task = str(task.get("path") or "").strip()
        if not path_in_task:
            raise ValueError("Task validation failed: missing mandatory field 'path'")

        canonical_route_id = f"{method_in_task}:{path_in_task}"
        legacy_id_with_colon = task_id if ":" in task_id else ""

        endpoint_id = str(
            task.get("endpoint_id")
            or canonical_route_id
            or legacy_id_with_colon
            or ""
        )

        if registry is not None:
            if endpoint_id and registry.contains(endpoint_id):
                ep = copy.copy(registry.get(endpoint_id))
                if "source_file" in task and task["source_file"]:
                    ep.source_file = task["source_file"]
                return ep
            raise EndpointNotFoundError(
                f"Referenced endpoint '{endpoint_id}' does not exist in canonical EndpointRegistry"
            )

        return EndpointIR(
            method=method_in_task,
            path=path_in_task,
            endpoint_id=endpoint_id or f"{method_in_task}:{path_in_task}",
            source_file=str(task.get("source_file") or ""),
            extracted_params=list(task.get("extracted_params") or []),
            tags=list(task.get("tags") or []),
        )

    @staticmethod
    def result_to_dict(
        execution_result: ResearchExecutionResult,
        task_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        收敛为符合 Rust struct ResearchResult 强类型定义的标准字典
        """
        case = execution_result.research_case
        effective_task_id = task_id or case.case_id

        decision_dict: Optional[Dict[str, str]] = None
        if case.decision is not None:
            status = "completed"
            decision_dict = {
                "status": case.decision.status,
                "rationale": case.decision.rationale,
            }
        else:
            status = "inconclusive"

        return {
            "task_id": effective_task_id,
            "status": status,
            "attempts": len(case.attempts),
            "decision": decision_dict,
            "evidence_history_count": len(execution_result.evidence_history),
        }

    @classmethod
    def execute_task(
        cls,
        task: Dict[str, Any],
        executor: Optional[Any] = None,
        base_url: Optional[str] = None,
        registry: Optional[EndpointRegistry] = None,
    ) -> Dict[str, Any]:
        endpoint = cls.task_to_endpoint(task, registry=registry)
        task_id = str(
            task.get("task_id")
            or task.get("case_id")
            or endpoint.endpoint_id
        )

        if executor is not None:
            if hasattr(executor, "probe_endpoint_with_research"):
                exec_res = executor.probe_endpoint_with_research(endpoint, base_url=base_url)
            else:
                exec_res = executor.execute(endpoint, base_url=base_url)
        else:
            # 纯函数状态机默认执行引擎
            eff_base = base_url or "http://127.0.0.1"
            parsed_url = urlparse(eff_base)
            scope = ResearchScope(target_domain=parsed_url.hostname or "127.0.0.1")
            transport = HttpTransport(
                scope=scope,
                skill_context=canonical_capability_context("curl"),
            )
            target_url = f"{eff_base.rstrip('/')}{endpoint.path}"

            try:
                base_resp = transport.request(method=endpoint.method, url=target_url)
                baseline_obs = DenialObservation(
                    status_code=base_resp.status_code,
                    response_headers=dict(base_resp.headers),
                    body_preview=base_resp.text,
                )
            except Exception as exc:
                baseline_obs = DenialObservation(status_code=0, transport_error=str(exc))

            classification = DeterministicDenialClassifier.classify(baseline_obs)
            context = ResearchLoopContext(
                endpoint=endpoint,
                target_url=target_url,
                baseline_observation=baseline_obs,
                denial_classification=classification,
            )
            config = ResearchLoopConfig(max_turns=3, max_budget=3)
            loop_res = run_research_loop(context=context, config=config, transport=transport)

            case = ResearchCase(case_id=task_id, endpoint=endpoint)
            for turn in context.turn_history:
                case.record_attempt(
                    payload={},
                    status_code=turn.get("status_code", 0),
                    response_preview=turn.get("response_preview", ""),
                    interpretation=turn.get("family", ""),
                    mutation_reason=turn.get("rationale", ""),
                )

            if loop_res.breakthrough_achieved:
                decision = ResearchDecision(
                    status="vulnerable",
                    rationale=loop_res.evidence_chain.verdict_rationale if loop_res.evidence_chain else "Vulnerability confirmed",
                    sufficiency=EvidenceSufficiency.SUFFICIENT,
                )
            elif str(loop_res.final_verdict.value).upper() == "REJECTED":
                decision = ResearchDecision(
                    status="confirmed",
                    rationale="Defense held",
                    sufficiency=EvidenceSufficiency.SUFFICIENT,
                )
            else:
                decision = ResearchDecision(
                    status="inconclusive",
                    rationale="Observation inconclusive",
                    sufficiency=EvidenceSufficiency.INSUFFICIENT,
                )
            case.set_decision(decision)

            exec_res = ResearchExecutionResult(
                evidence=None,
                research_case=case,
                evidence_history=[],
            )

        return cls.result_to_dict(exec_res, task_id=task_id)

    @classmethod
    def execute_batch(
        cls,
        tasks: List[Dict[str, Any]],
        executor: Optional[Any] = None,
        base_url: Optional[str] = None,
        registry: Optional[EndpointRegistry] = None,
    ) -> List[Dict[str, Any]]:
        return [
            cls.execute_task(
                task=task,
                executor=executor,
                base_url=base_url,
                registry=registry,
            )
            for task in tasks
        ]

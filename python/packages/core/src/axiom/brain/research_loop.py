# -*- coding: utf-8 -*-
from __future__ import annotations
from dataclasses import dataclass, field
import json
from typing import Any, Dict, List, Optional, Set, TYPE_CHECKING
from urllib.parse import urlparse

from axiom.brain.loop_types import (
    AbortSignal,
    QueueMode,
    ResearchEvent,
    ResearchEventSink,
    ResearchEventType,
    ResearchMessage,
    ResearchMessageRole,
    SteeringMessage,
)
from axiom.brain.model_provider import OpenAICompatibleProvider
from axiom.brain.research_controller import (
    CandidateAction,
    ControlPlaneConfig,
    ResearchAction,
    ResearchControlState,
    ResearchController,
)
from axiom.planner.adaptive_selector import AdaptiveExperimentSelector, PrioritizedExperiment
from axiom.oracle.denial import (
    DenialClassificationResult,
    DenialObservation,
    DeterministicDenialClassifier,
)
from axiom.evidence.chain import EvidenceChain, EvidenceVerdict, ReplayRecord
from axiom.ast.models import EndpointIR
from axiom.oracle.semantic import (
    EquivalenceVerdict,
    SemanticEquivalenceEvaluator,
)
from axiom.oracle.transform import (
    TransformationFamilyRegistry,
    TransformationVariant,
)

if TYPE_CHECKING:
    from axiom.tools.transport import HttpTransport


@dataclass
class ResearchLoopConfig:
    max_turns: int = 12
    max_budget: int = 12
    queue_mode: QueueMode = QueueMode.ONE_AT_A_TIME
    steering_queue: List[SteeringMessage] = field(default_factory=list)
    follow_up_queue: List[SteeringMessage] = field(default_factory=list)
    selector: Optional[AdaptiveExperimentSelector] = None
    evaluator: Optional[SemanticEquivalenceEvaluator] = None
    expected_resource_markers: Optional[List[str]] = None
    public_root_preview: Optional[str] = None
    llm_provider: Optional[OpenAICompatibleProvider] = None
    control_plane_enabled: bool = False
    controller: Optional[ResearchController] = None
    control_plane_config: Optional[ControlPlaneConfig] = None


@dataclass
class ResearchLoopContext:
    endpoint: EndpointIR
    target_url: str
    baseline_observation: DenialObservation
    denial_classification: DenialClassificationResult
    messages: List[ResearchMessage] = field(default_factory=list)
    tried_variants: Set[str] = field(default_factory=set)
    turn_history: List[Dict[str, Any]] = field(default_factory=list)
    evidence_chain: Optional[EvidenceChain] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ResearchLoopResult:
    context: ResearchLoopContext
    final_verdict: EvidenceVerdict
    evidence_chain: Optional[EvidenceChain]
    turns_executed: int
    probes_dispatched: int
    breakthrough_achieved: bool
    aborted: bool
    abort_reason: Optional[str] = None
    reason_code: str = ""


def format_poc_curl(variant: TransformationVariant) -> str:
    method = variant.method.upper()
    parts = [f"curl -s -i -X {method} '{variant.url}'"]
    for k, v in sorted(variant.headers.items()):
        parts.append(f"-H '{k}: {v}'")
    if variant.payload:
        data_str = json.dumps(variant.payload, ensure_ascii=False)
        parts.append(f"--data '{data_str}'")
    return " \\\n  ".join(parts)


def run_research_loop(
    context: ResearchLoopContext,
    config: ResearchLoopConfig,
    transport: HttpTransport,
    emit: Optional[ResearchEventSink] = None,
    signal: Optional[AbortSignal] = None,
) -> ResearchLoopResult:
    def _emit(event_type: ResearchEventType, payload: Optional[Dict[str, Any]] = None) -> None:
        if emit is not None:
            emit(ResearchEvent(event_type=event_type, payload=payload or {}))

    _emit(ResearchEventType.LOOP_START, {
        "target_endpoint": context.endpoint.endpoint_id,
        "target_url": context.target_url,
        "baseline_status": context.baseline_observation.status_code,
    })
    _emit(ResearchEventType.DENIAL_CLASSIFIED, {
        "primary_hypothesis": context.denial_classification.primary_hypothesis.to_dict(),
        "frontend_component": context.denial_classification.frontend_component.value,
    })

    selector = config.selector or AdaptiveExperimentSelector(default_budget=config.max_budget)
    target_verb = context.endpoint.method.upper()
    raw_variants = TransformationFamilyRegistry.generate_all(
        url=context.target_url,
        method=context.endpoint.method,
        target_verb=target_verb,
    )
    pending_variants = [v for v in raw_variants if v.variant_id not in context.tried_variants]
    prioritized_queue = selector.select(
        variants=pending_variants,
        classification=context.denial_classification,
        max_budget=config.max_budget,
    )

    turn_index = 0
    probes_count = 0
    breakthrough = False
    evidence_chain: Optional[EvidenceChain] = None
    executed_status_codes: List[int] = []
    parsed_url = urlparse(context.target_url)
    root_url = f"{parsed_url.scheme}://{parsed_url.netloc}/"
    public_root_preview = config.public_root_preview
    last_response_preview = context.baseline_observation.body_preview

    max_decisions = (
        config.control_plane_config.max_decisions
        if config.control_plane_config is not None
        else config.max_budget
    )
    decisions_count = 0
    controller_stopped = False
    control_state = ResearchControlState(
        current_status="EXECUTING",
        tried_variants=set(context.tried_variants),
        last_observation_summary="",
    )

    def _run_turn(current_exp: PrioritizedExperiment) -> bool:
        nonlocal breakthrough, evidence_chain, last_response_preview, probes_count, public_root_preview
        variant = current_exp.variant
        context.tried_variants.add(variant.variant_id)
        _emit(ResearchEventType.TURN_START, {
            "turn": turn_index,
            "variant_id": variant.variant_id,
            "family": variant.family.value,
            "priority_score": current_exp.priority_score,
            "rationale": current_exp.selection_rationale,
        })
        _emit(ResearchEventType.VARIANT_SELECTED, {
            "variant_id": variant.variant_id,
            "priority_score": current_exp.priority_score,
        })
        _emit(ResearchEventType.PROBE_DISPATCHED, {
            "method": variant.method,
            "url": variant.url,
            "headers": variant.headers,
        })

        try:
            resp_var = transport.request(
                method=variant.method,
                url=variant.url,
                payload=variant.payload,
                headers=variant.headers,
                timeout=5,
            )
            probes_count += 1
            executed_status_codes.append(resp_var.status_code)
            last_response_preview = resp_var.text
        except Exception as exc:
            probes_count += 1
            executed_status_codes.append(0)
            _emit(ResearchEventType.PROBE_RESPONDED, {
                "status_code": 0,
                "error": str(exc),
            })
            _emit(ResearchEventType.TURN_END, {"turn": turn_index, "outcome": "transport_error"})
            return False

        _emit(ResearchEventType.PROBE_RESPONDED, {
            "status_code": resp_var.status_code,
            "body_length": len(resp_var.text),
        })

        cand_obs = DenialObservation(
            status_code=resp_var.status_code,
            response_headers=dict(resp_var.headers),
            body_preview=resp_var.text,
        )
        context.turn_history.append({
            "turn": turn_index,
            "method": variant.method,
            "url": variant.url,
            "status_code": resp_var.status_code,
            "variant_id": variant.variant_id,
            "family": variant.family.value,
            "response_preview": resp_var.text[:200],
            "rationale": variant.rationale,
        })

        if variant.url.rstrip("/") == root_url.rstrip("/") and public_root_preview is None:
            try:
                clean_root_headers = {
                    k: v for k, v in variant.headers.items()
                    if not k.lower().startswith(("x-rewrite", "x-original"))
                }
                resp_root = transport.request(
                    method="GET",
                    url=root_url,
                    payload={},
                    headers=clean_root_headers,
                    timeout=5,
                )
                public_root_preview = resp_root.text
            except Exception:
                pass

        sem_result = SemanticEquivalenceEvaluator.evaluate(
            baseline=context.baseline_observation,
            candidate=cand_obs,
            variant=variant,
            expected_resource_markers=config.expected_resource_markers,
            public_root_preview=public_root_preview,
        )

        control_state.last_observation_summary = (
            f"status={resp_var.status_code} "
            f"semantic_verdict={sem_result.verdict.value} "
            f"differential_status_delta={sem_result.differential.status_delta} "
            f"body_preview={cand_obs.body_preview[:200]}"
        )

        _emit(ResearchEventType.DIFFERENTIAL_COMPUTED, {
            "status_delta": sem_result.differential.status_delta,
            "body_hash_changed": sem_result.differential.body_hash_changed,
            "redirect_to_auth": sem_result.differential.redirect_to_auth_barrier,
        })
        _emit(ResearchEventType.SEMANTIC_EVALUATED, {
            "verdict": sem_result.verdict.value,
            "rationale": sem_result.rationale,
        })

        if sem_result.verdict == EquivalenceVerdict.DIFFERENT_RESOURCE:
            context.messages.append(ResearchMessage(
                role=ResearchMessageRole.TOOL_RESULT,
                content=f"Rejected: {sem_result.rationale}",
                variant_ref=variant.variant_id,
            ))
            _emit(ResearchEventType.TURN_END, {"turn": turn_index, "outcome": "rejected_different_resource"})
            return False

        is_soft = DeterministicDenialClassifier._parse_soft_denial(cand_obs) is not None
        is_html = cand_obs.body_preview.strip().lower().startswith(("<!doctype html", "<html"))

        if 200 <= resp_var.status_code <= 299 and not is_soft and not is_html:
            _emit(ResearchEventType.REPLAY_STARTED, {"variant_id": variant.variant_id})
            replay_successes = 1
            total_replays = 2
            for _ in range(total_replays - 1):
                try:
                    rep_resp = transport.request(
                        method=variant.method,
                        url=variant.url,
                        payload=variant.payload,
                        headers=variant.headers,
                        timeout=5,
                    )
                    probes_count += 1
                    executed_status_codes.append(rep_resp.status_code)
                    if 200 <= rep_resp.status_code <= 299:
                        replay_successes += 1
                except Exception:
                    probes_count += 1
                    executed_status_codes.append(0)

            is_stable = (replay_successes == total_replays)
            _emit(ResearchEventType.REPLAY_COMPLETED, {
                "is_stable": is_stable,
                "replays_matched": f"{replay_successes}/{total_replays}",
            })

            if not is_stable:
                context.messages.append(ResearchMessage(
                    role=ResearchMessageRole.TOOL_RESULT,
                    content="Replay unstable, marked inconclusive",
                    variant_ref=variant.variant_id,
                ))
                _emit(ResearchEventType.TURN_END, {"turn": turn_index, "outcome": "unstable_replay"})
                return False

            breakthrough = True
            evidence_chain = EvidenceChain(
                chain_id=f"CHAIN-{context.endpoint.endpoint_id}-{variant.variant_id}",
                target_domain=parsed_url.netloc,
                is_scope_verified=True,
                baseline_observation=context.baseline_observation,
                applied_variant=variant,
                candidate_observation=cand_obs,
                semantic_result=sem_result,
                security_invariant_violated=True,
                invariant_rationale=f"403拒绝边界被变异算子成功突破: {variant.rationale}",
                replay_record=ReplayRecord(
                    total_replays=total_replays,
                    successful_replays=replay_successes,
                    is_stable=True,
                    reproduced_status_codes=[resp_var.status_code] * replay_successes,
                    rationale="同态发包稳定性核验通过",
                ),
                verdict=EvidenceVerdict.CANDIDATE,
                verdict_rationale=sem_result.rationale,
                poc_code=format_poc_curl(variant),
            )
            context.evidence_chain = evidence_chain
            context.messages.append(ResearchMessage(
                role=ResearchMessageRole.TOOL_RESULT,
                content=f"Breakthrough verified via {variant.variant_id}: {resp_var.text[:200]}",
                variant_ref=variant.variant_id,
            ))
            _emit(ResearchEventType.TURN_END, {"turn": turn_index, "outcome": "breakthrough"})
            return True

        _emit(ResearchEventType.TURN_END, {"turn": turn_index, "outcome": "no_penetration"})
        return False

    def _select_via_controller() -> Optional[PrioritizedExperiment]:
        nonlocal decisions_count, controller_stopped
        if controller_stopped or decisions_count >= max_decisions:
            return None
        controller = (
            config.controller
            or ResearchController(
                max_reason_length=(config.control_plane_config.max_reason_length
                                   if config.control_plane_config else 500),
                max_llm_attempts=(config.control_plane_config.max_llm_attempts
                                  if config.control_plane_config else 1),
            )
        )
        candidates = [CandidateAction.from_prioritized(e) for e in prioritized_queue]
        control_state.tried_variants = set(context.tried_variants)
        control_state.current_status = "EXECUTING"
        decisions_count += 1
        decision = controller.decide(
            candidates=candidates,
            state=control_state,
            llm_provider=config.llm_provider,
            emit=(lambda evt: _emit(evt.event_type, evt.payload)) if emit is not None else None,
        )
        if decision.action == ResearchAction.STOP:
            controller_stopped = True
            return None
        for i, exp in enumerate(prioritized_queue):
            if exp.variant.variant_id == decision.target_id:
                return prioritized_queue.pop(i)
        return prioritized_queue.pop(0)

    while turn_index < config.max_turns and prioritized_queue:
        if signal is not None and signal.is_aborted:
            _emit(ResearchEventType.ABORTED, {"reason": signal.reason})
            break

        if config.steering_queue:
            steer_msgs_to_process = []
            if config.queue_mode == QueueMode.ONE_AT_A_TIME:
                steer_msgs_to_process.append(config.steering_queue.pop(0))
            else:
                steer_msgs_to_process.extend(config.steering_queue)
                config.steering_queue.clear()
            for s_msg in steer_msgs_to_process:
                r_msg = s_msg.to_research_message()
                context.messages.append(r_msg)
                _emit(ResearchEventType.STEERING_INJECTED, {
                    "source": s_msg.source,
                    "instruction": s_msg.content,
                })

        turn_index += 1
        if config.control_plane_enabled:
            current_exp = _select_via_controller()
            if current_exp is None:
                outcome = "budget_exhausted" if decisions_count >= max_decisions else "controller_stop"
                _emit(ResearchEventType.TURN_END, {"turn": turn_index, "outcome": outcome})
                break
        else:
            current_exp = prioritized_queue.pop(0)
        if _run_turn(current_exp):
            break

    llm_failed = False
    control_phase2_run = False
    if not breakthrough and (signal is None or not signal.is_aborted):
        if config.control_plane_enabled:
            if not controller_stopped and decisions_count < max_decisions and prioritized_queue:
                turn_index += 1
                chosen = _select_via_controller()
                if chosen is not None:
                    control_phase2_run = _run_turn(chosen)
            if control_phase2_run:
                breakthrough = True
        elif config.llm_provider is not None:
            pass # LLM CoT reasoning stubbed for deterministic testing

    if config.follow_up_queue:
        follow_up_msg = config.follow_up_queue.pop(0)
        context.messages.append(follow_up_msg.to_research_message())

    # 异常单射硬化：严禁将 429 限流与网络断流错误归纳为 REJECTED (防守成功)
    if breakthrough:
        final_verdict = EvidenceVerdict.CANDIDATE
        reason_code = "BREAKTHROUGH"
    elif signal is not None and signal.is_aborted:
        final_verdict = EvidenceVerdict.INCONCLUSIVE
        reason_code = "ABORTED"
    elif llm_failed:
        final_verdict = EvidenceVerdict.INCONCLUSIVE
        reason_code = "LLM_FAILED"
    elif probes_count == 0 and not executed_status_codes:
        # D1: 没有发出任何探测请求，不得把“未测试”归纳为 REJECTED（防守成功）。
        final_verdict = EvidenceVerdict.INCONCLUSIVE
        reason_code = "ZERO_PROBES"
    elif executed_status_codes and any(sc == 429 for sc in executed_status_codes) and not any(200 <= sc <= 299 for sc in executed_status_codes):
        final_verdict = EvidenceVerdict.RATE_LIMITED
        reason_code = "RATE_LIMITED"
    elif executed_status_codes and all(sc == 0 for sc in executed_status_codes):
        final_verdict = EvidenceVerdict.TRANSPORT_FAILED
        reason_code = "TRANSPORT_FAILED"
    else:
        final_verdict = EvidenceVerdict.REJECTED
        reason_code = "NO_SIGNAL"

    _emit(ResearchEventType.LOOP_END, {
        "final_verdict": final_verdict.value,
        "turns_executed": turn_index,
        "probes_dispatched": probes_count,
        "breakthrough_achieved": breakthrough,
        "reason_code": reason_code,
    })

    return ResearchLoopResult(
        context=context,
        final_verdict=final_verdict,
        evidence_chain=evidence_chain,
        turns_executed=turn_index,
        probes_dispatched=probes_count,
        breakthrough_achieved=breakthrough,
        aborted=signal.is_aborted if signal else False,
        abort_reason=signal.reason if signal else None,
        reason_code=reason_code,
    )

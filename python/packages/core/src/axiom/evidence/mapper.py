# -*- coding: utf-8 -*-
"""
Axiom 探针尝试事实到标准证据链的映射器 (100% Invar 原装)
确保微观发包与响应序列能够无损转换为具备血统追踪与抗篡改哈希的标准 EvidenceRecord 序列。
"""
from __future__ import annotations

from typing import List, Optional

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import ProbeAttempt, ResearchCase
from axiom.evidence.models import (
    AuthPrincipal,
    EvidenceRecord,
    HTTPRequestLog,
    HTTPResponseLog,
)


class ProbeAttemptEvidenceMapper:
    """
    将微观 ProbeAttempt 事实映射为可追溯标准证据链记录
    """

    @classmethod
    def to_evidence(
        cls,
        endpoint: EndpointIR,
        attempt: ProbeAttempt,
        target_url: str,
        run_id: str = "RUN-LOCAL-001",
        task_id: str = "TASK-001",
        principal: Optional[AuthPrincipal] = None,
    ) -> EvidenceRecord:
        """
        单次尝试映射为 EvidenceRecord
        """
        req_headers = {"Content-Type": "application/json"}
        if principal and principal.token:
            req_headers["Authorization"] = f"Bearer {principal.token}"

        request_log = HTTPRequestLog(
            method=endpoint.method.upper(),
            url=target_url,
            headers=req_headers,
            body=attempt.payload,
        )

        response_log = HTTPResponseLog(
            status_code=attempt.status_code,
            headers={"Content-Type": "application/json"},
            body_preview=attempt.response_preview,
        )

        return EvidenceRecord(
            endpoint=endpoint,
            request=request_log,
            response=response_log,
            run_id=run_id,
            task_id=task_id,
            attempt_id=attempt.attempt_number,
            principal=principal,
        )

    @classmethod
    def to_evidence_records(
        cls,
        case: ResearchCase,
        target_url: str,
        run_id: str = "RUN-LOCAL-001",
        principal: Optional[AuthPrincipal] = None,
    ) -> List[EvidenceRecord]:
        """
        将 ResearchCase 内积累的全部 attempts 映射为不可变的 EvidenceRecord 历史序列
        """
        records: List[EvidenceRecord] = []
        for attempt in case.attempts:
            rec = cls.to_evidence(
                endpoint=case.endpoint,
                attempt=attempt,
                target_url=target_url,
                run_id=run_id,
                task_id=case.case_id,
                principal=principal,
            )
            records.append(rec)
        return records

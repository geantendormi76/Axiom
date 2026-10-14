# -*- coding: utf-8 -*-
"""
Task 29 — Authorized Live Canary Baseline (Contract Proof)

方向 α：contract test 直接驱动冻结原语，不复用 run_pipeline 的 finding breakthrough 路径。

性质：Contract Proof，不是 Feature Expansion。

目标：证明下列冻结原语链可运行——

    Authorization Record -> ResearchScope -> RoE Enforcement
        -> Authorized HTTP Request (allowed / blocked)
        -> Evidence Artifact -> Receipt Boundary

不新增 runner / gate / model；不修改 run_pipeline / RoE gate / evidence model /
submission gate / fresh verifier。只复用以下冻结原语：

    - axiom.brain.scope.CanaryAuthorizationRecord / ResearchScope / RoEEnforcementGate
    - axiom.brain.scope.AuthorizationPrerequisiteError / DestructiveActionBlockedError
    - axiom.brain.canary_execution_adapter.ExecutionRunnerAdapter / ExecutionRequest
    - axiom.brain.canary_execution_receipt.ExecutionReceiptBuilder

本测试不重新制造 FreshVerification 链、不依赖漏洞 finding：
EvidenceReceipt 仅需要一个 CONTRACT_READY contract + AUTHORIZED binding，
即可证明「已授权只读金丝雀执行」产生可进入 evidence/receipt 的事实。
"""
import datetime as _datetime
import types
import unittest

from axiom.brain.scope import (
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    DestructiveActionBlockedError,
    ResearchScope,
    RoEEnforcementGate,
)
from axiom.brain.canary_execution_adapter import (
    ExecutionRequest,
    ExecutionRunnerAdapter,
)
from axiom.brain.canary_execution_receipt import (
    AUTHORIZED,
    ExecutionReceiptBuilder,
    RECEIPT_READY,
)


def _utcnow() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class TestAuthorizedLiveCanaryBaselineContract(unittest.TestCase):
    """冻结原语链：authorization -> scope -> RoE -> execution -> evidence/receipt。"""

    TARGET_DOMAIN = "canary-partner.test"

    def _valid_record(self, valid_until: str) -> CanaryAuthorizationRecord:
        return CanaryAuthorizationRecord(
            authorization_id="AUTH-CANARY-T29-001",
            target_domain=self.TARGET_DOMAIN,
            authorized_by="Lead Security Auditor",
            authorized_at=_utcnow(),
            valid_until=valid_until,
            engagement_type="READ_ONLY_CANARY",
            allow_destructive=False,
            notes="Formal read-only live canary baseline",
        )

    def _scope(self, record: CanaryAuthorizationRecord) -> ResearchScope:
        return ResearchScope(
            target_domain=self.TARGET_DOMAIN,
            authorization_record=record,
            allow_destructive=False,
        )

    # ------------------------------------------------------------------
    # Case A — Authorized Success：request allowed + evidence created + receipt generated
    # ------------------------------------------------------------------
    def test_case_a_authorized_read_only_canary_get_produces_evidence_and_receipt(self) -> None:
        """READ_ONLY_CANARY + 生效窗口内 + GET → RoE 放行，执行契约装配，产生 RECEIPT_READY 回执。"""
        record = self._valid_record(
            (_datetime.datetime.now(_datetime.timezone.utc) + _datetime.timedelta(hours=1))
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        scope = self._scope(record)

        # (1) request allowed：RoE 门禁在触网前放行只读 GET。
        RoEEnforcementGate.assert_allowed(
            url=f"https://{self.TARGET_DOMAIN}/api/v1/health",
            method="GET",
            scope=scope,
        )

        # (2) evidence created + (3) receipt generated：复用冻结执行回执装配链。
        contract = ExecutionRunnerAdapter().prepare(
            ExecutionRequest(
                target_scope=self.TARGET_DOMAIN,
                authorized_context=types.SimpleNamespace(
                    authorization_reference=record.authorization_id
                ),
                approved_methods=("GET",),
                audit_context={"event": "live_canary_read"},
            )
        )
        self.assertEqual(contract.status, "CONTRACT_READY")

        binding = ExecutionReceiptBuilder().bind_authorization(
            contract,
            types.SimpleNamespace(authorization_reference=record.authorization_id),
        )
        self.assertEqual(binding.status, AUTHORIZED)

        evidence_ref = f"ev:canary:{record.authorization_id}"
        receipt = ExecutionReceiptBuilder().receipt(binding, evidence_ref=evidence_ref)

        # 证据引用进入回执，回执处于 RECEIPT_READY。
        self.assertEqual(receipt.evidence_ref, evidence_ref)
        self.assertEqual(receipt.status, RECEIPT_READY)
        self.assertTrue(receipt.receipt_id)

    # ------------------------------------------------------------------
    # Case B — Expired Authorization：AuthorizationPrerequisiteError before network
    # ------------------------------------------------------------------
    def test_case_b_expired_authorization_blocks_before_network(self) -> None:
        """有效目标 + valid_until 已过期 → 在触网前抛出 AuthorizationPrerequisiteError。"""
        past = (_datetime.datetime.now(_datetime.timezone.utc) - _datetime.timedelta(hours=1)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        record = self._valid_record(past)
        scope = self._scope(record)

        with self.assertRaises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed(
                url=f"https://{self.TARGET_DOMAIN}/api/v1/health",
                method="GET",
                scope=scope,
            )

    # ------------------------------------------------------------------
    # Case C — Method Violation：DestructiveActionBlockedError before network
    # ------------------------------------------------------------------
    def test_case_c_read_only_canary_delete_blocks_before_network(self) -> None:
        """READ_ONLY_CANARY + DELETE → 在触网前抛出 DestructiveActionBlockedError。"""
        record = self._valid_record(
            (_datetime.datetime.now(_datetime.timezone.utc) + _datetime.timedelta(hours=1))
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        scope = self._scope(record)

        with self.assertRaises(DestructiveActionBlockedError):
            RoEEnforcementGate.assert_allowed(
                url=f"https://{self.TARGET_DOMAIN}/api/v1/orders/1001",
                method="DELETE",
                scope=scope,
            )


if __name__ == "__main__":
    unittest.main()
